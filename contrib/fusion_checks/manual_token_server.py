#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Tests for token_server.py (unit, endpoint, and whole scripted token/plain fusions)."""

import queue
import socket
import ssl
import threading
import time
import unittest
from unittest import mock

from electroncash import schnorr

from electroncash_plugins.fusion import comms
from electroncash_plugins.fusion import fusion_pb2 as pb
from electroncash_plugins.fusion import fusion_token_pb2 as token_pb
from electroncash_plugins.fusion import token_server
from electroncash_plugins.fusion import server
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion.comms import get_current_genesis_hash, recv_pb
from electroncash_plugins.fusion.connection import Connection, open_connection
from electroncash_plugins.fusion.protocol import Protocol
from electroncash_plugins.fusion.util import FusionError, calc_initial_hash, gen_keypair, sha256, size_of_input, size_of_output
from electroncash_plugins.fusion.validation import ValidationError
from .scripted import (CATEGORY, FEERATE, OTHER_CATEGORY, TOKEN_HOLDINGS, TOKEN_NUM as NUM,
                       TOKEN_TIER_A, TOKEN_TIER_C, TOKEN_TIERS, Q, Case, Chain, FakeNetwork,
                       TokenMember, covert_component, plain_output, token_input, token_output, token_tier)
from .wallets import Announced

TIER, OTHER_TIER = 10000, 33000
SHRUNK = ((server.Params, 'num_components', NUM),
          (Protocol, 'WARMUP_TIME', 0.3),
          (Protocol, 'TS_EXPECTING_COMMITMENTS', 4.0),
          (Protocol, 'T_START_COMPS', 0.5),
          (Protocol, 'TS_EXPECTING_COVERT_COMPONENTS', 6.0),
          (Protocol, 'TS_EXPECTING_COVERT_SIGNATURES', 10.0))


class FakeClient:
    def __init__(self, ip='127.0.0.1'):
        self.ip = ip
        self.dead = False
        self.killed = []
        self.errors = []

    def kill(self, reason=None):
        self.dead = True
        self.killed.append(reason)

    def error(self, msg):
        self.errors.append(msg)
        raise FusionError('Rejected client: ' + msg)


class TestServerPieces(Case):

    def test_fee_client_thread_and_covert_frame_limits(self):
        # min_excess_fee scales with overhead, min_safe_clients, and feerate.
        self.assertEqual(token_server.min_excess_fee(), 12)  # ceil(67 / 6)
        orig_min, orig_rate = server.Params.min_safe_clients, server.Params.component_feerate
        try:
            server.Params.min_safe_clients = 3
            self.assertEqual(token_server.min_excess_fee(), 23)  # ceil(67 / 3)
            server.Params.min_safe_clients = 6
            server.Params.component_feerate = 2000
            self.assertEqual(token_server.min_excess_fee(), 23)  # ceil(134 / 6)
        finally:
            server.Params.min_safe_clients, server.Params.component_feerate = orig_min, orig_rate

        # TokenClientThread error framing and max 25 x 23 component list transfer.
        ours, theirs = socket.socketpair()
        thread = token_server.TokenClientThread(Connection(ours, 5))
        peer = Connection(theirs, 5)
        self.addCleanup(thread.connection.close)
        self.addCleanup(peer.close)

        thread.send_error('no')
        self.assertEqual(peer.recv_message(), pb.ServerMessage(error=pb.Error(message='no')).SerializeToString())
        with self.assertRaises(FusionError):
            thread.error('later')
        got = token_pb.ServerMessage.FromString(peer.recv_message())
        self.assertEqual(got.error.message, 'later')

        components = [bytes([n % 251]) * tt.MAX_COMPONENT_SIZE for n in range(23 * 25)]
        share = pb.ShareCovertComponents(components=components, session_hash=bytes(32))
        self.assertLess(share.ByteSize() + 16, Connection.MAX_MSG_LENGTH)
        sender = threading.Thread(target=thread.send, args=(share,), kwargs=dict(timeout=20))
        sender.start()
        got = token_pb.ServerMessage.FromString(peer.recv_message(timeout=20))
        sender.join(20)
        self.assertEqual(list(got.sharecovertcomponents.components), components)

        # CovertServer rules and frame-size enforcement (token + alpha13 optional cap).
        round_priv, _pub_u, round_pub = gen_keypair()
        plain_covert = token_server.TokenCovertServer('127.0.0.1', None)
        self.addCleanup(plain_covert.listensock.close)
        with self.assertRaises(ValidationError) as cm:
            plain_covert.check_component(covert_component(token_input(1), round_priv), round_pub, FEERATE)
        self.assertEqual(cm.exception.args[0], 'token data outside a CashTokenFusion round')

        covert = token_server.TokenCovertServer('127.0.0.1', TOKEN_TIER_A)
        covert.noisy = False
        covert.start()
        self.addCleanup(covert.join, 5)
        self.addCleanup(covert.stop)
        covert.start_components(round_pub, FEERATE)

        over = open_connection(covert.host, covert.port, conn_timeout=5, default_timeout=10)
        self.addCleanup(over.close)
        over.socket.sendall(Connection.magic + (tt.MAX_COVERT_FRAME_SIZE + 1).to_bytes(4, 'big'))
        self.assert_closed(over.socket, timeout=10)

        blob = token_output(1)
        for comp_blob, expect in ((blob, 'ok'), (token_input(2, sats=649), 'error')):
            conn = open_connection(covert.host, covert.port, conn_timeout=5, default_timeout=10)
            self.addCleanup(conn.close)
            conn.send_message(pb.CovertMessage(component=covert_component(comp_blob, round_priv)).SerializeToString())
            self.assertEqual(pb.CovertResponse.FromString(conn.recv_message(timeout=10)).WhichOneof('msg'), expect)
        self.assertEqual(list(covert.end_components()), [blob])

        self.assertIs(server.Params.limit_covert_frames, False)
        plain_blob = plain_output(1)
        for limit_on in (False, True):
            self.patch(server.Params, 'limit_covert_frames', limit_on)
            cs = server.CovertServer('127.0.0.1')
            cs.noisy = False
            cs.start()
            self.addCleanup(cs.join, 5)
            self.addCleanup(cs.stop)
            cs.start_components(round_pub, FEERATE)
            if not limit_on:
                c = open_connection(cs.host, cs.port, conn_timeout=5, default_timeout=10)
                self.addCleanup(c.close)
                bloated = pb.CovertMessage(component=covert_component(plain_blob, round_priv,
                                                                      round_pubkey=bytes(199000))).SerializeToString()
                c.send_message(bloated)
                self.assertEqual(pb.CovertResponse.FromString(c.recv_message(timeout=10)).WhichOneof('msg'), 'ok')
                self.assertEqual(list(cs.end_components()), [plain_blob])
            else:
                bad = open_connection(cs.host, cs.port, conn_timeout=5, default_timeout=10)
                self.addCleanup(bad.close)
                bad.socket.sendall(Connection.magic + (tt.MAX_COVERT_FRAME_SIZE + 1).to_bytes(4, 'big'))
                self.assert_closed(bad.socket, timeout=10)
                padded = next(
                    f for f in (pb.CovertMessage(component=covert_component(
                        plain_blob, round_priv, round_pubkey=round_pub + bytes(n))).SerializeToString()
                        for n in range(400))
                    if len(f) == tt.MAX_COVERT_FRAME_SIZE)
                c = open_connection(cs.host, cs.port, conn_timeout=5, default_timeout=10)
                self.addCleanup(c.close)
                c.send_message(padded)
                self.assertEqual(pb.CovertResponse.FromString(c.recv_message(timeout=10)).WhichOneof('msg'), 'ok')
                self.assertEqual(list(cs.end_components()), [plain_blob])

    def test_controller_server_validation_and_floors(self):
        self.without_native_library()
        orig_num = server.Params.num_components
        server.Params.num_components = 5
        try:
            clients = [FakeClient() for _ in range(6)]
            ctl = token_server.TokenFusionController(FakeNetwork(), TIER, clients, '127.0.0.1', token_tier=TOKEN_TIER_A)
            begin, h1 = ctl.fusion_begin(b'covert.example', 8777, 1700000000)
            plain_begin, h2 = token_server.TokenFusionController(FakeNetwork(), TIER, clients, '127.0.0.1').fusion_begin(
                b'covert.example', 8777, 1700000000)
            self.assertEqual(begin.token_tier, TOKEN_TIER_A)
            self.assertFalse(plain_begin.HasField('token_tier'))
            self.assertEqual(len({h1, h2, calc_initial_hash(TIER, b'covert.example', 8777, False, 1700000000)}), 3)

            def tier_list(n_in=6, n_fused=12, n_rem=3):
                return ([token_input(n) for n in range(n_in)] + [token_output(n) for n in range(n_fused)]
                        + [token_output(100 + n, amount=7) for n in range(n_rem)])

            with self.assertRaises(FusionError) as cm:
                ctl.check_component_list(tier_list(6, 11, 5), False)
            self.assertEqual(str(cm.exception), 'too few token components in this round')
            self.assertIsNone(ctl.check_component_list(tier_list(4, 11, 5), True))
            with self.assertRaisesRegex(FusionError, 'too few covert components to enter blame safely'):
                ctl.check_component_list(tier_list(1, 1, 0), True)
            with self.assertRaises(FusionError) as cm:
                ctl.check_component_list([b'%d' % n for n in range(31)], True)
            self.assertEqual(str(cm.exception), 'more components than the players could have signed')
        finally:
            server.Params.num_components = orig_num

        # Startup validation, coarse BCH tiers, deduplication, status update, and standard tx size cap.
        with self.assertRaises(ValidationError):
            token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, [token_tier(CATEGORY, 7, min_token_inputs=5)])
        with self.assertRaises(ValueError):
            token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, [TOKEN_TIER_A, token_tier(CATEGORY, Q)])

        srv = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS)
        self.addCleanup(srv.listensock.close)
        self.assertEqual(srv.bch_tiers, token_server.TOKEN_BCH_TIERS)
        self.assertEqual(tuple(srv.server_hello('').tiers), token_server.TOKEN_BCH_TIERS)
        self.assertEqual(srv.ip_max_simul_fuse(token_pb.JoinPools(tiers=[TIER], token_tier_category=CATEGORY,
                                                                  token_tier_quanta=[Q])), 1)
        self.assertEqual(srv.ip_max_simul_fuse(token_pb.JoinPools(tiers=[TIER])), server.Params.ip_max_simul_fuse)
        custom = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS, tiers=(10000, 12000))
        self.addCleanup(custom.listensock.close)
        self.assertEqual(custom.bch_tiers, (10000, 12000))
        with self.assertRaises(ValueError):
            token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS, tiers=())
        bad_net = FakeNetwork()
        bad_net.interface = type('Iface', (), {})()
        bad_net.synchronous_get = lambda req, timeout=None: {'protocol_max': '1.4.2'}
        with self.assertRaises(tt.UnexpectedServerResponse):
            token_server.TokenFusionServer(None, bad_net, '127.0.0.1', 0, TOKEN_TIERS)

        def join(**fields):
            c = FakeClient()
            try:
                return set(srv.pools_for(c, token_pb.JoinPools(**fields))), []
            except ValidationError as e:
                return None, [e.args[0]]

        self.assertEqual(join(tiers=[TIER, TIER], token_tier_category=CATEGORY, token_tier_quanta=[Q, Q]),
                         ({token_server.TokenTierPool(TIER, CATEGORY, Q)}, []))
        pools, errs = join(tiers=[TIER, OTHER_TIER] * 5000, token_tier_category=CATEGORY,
                           token_tier_quanta=[Q, 5 * Q] * 5000)
        self.assertEqual((len(pools), errs), (4, []))
        for bad_fields, reason in (
            (dict(tiers=[12345]), 'Invalid tier selected'),
            (dict(tiers=[TIER], token_tier_quanta=[Q]), 'CashTokenFusion quanta without a category'),
            (dict(tiers=[TIER], token_tier_category=CATEGORY), 'No CashTokenFusion quanta'),
            (dict(tiers=[TIER], token_tier_category=CATEGORY, token_tier_quanta=[100]),
             'Invalid CashTokenFusion quantum selected'),
        ):
            self.assertEqual(join(**bad_fields), (None, [reason]))

        status = pb.TierStatusUpdate.TierStatus
        update = srv.status_update({token_server.TokenTierPool(TIER, CATEGORY, Q): status(players=3, min_players=8,
                                                                                           max_players=25, time_remaining=7)})
        self.assertEqual((update.token_tier_statuses[0].max_players, update.token_tier_statuses[0].time_remaining), (25, 7))

        largest_in = size_of_input(b'\x04' + bytes(64))
        tx, _ = tt.tx_from_components([], bytes(32), TOKEN_TIER_A)
        max_size = 4 + 3 + 1 + size_of_output(tx.outputs()[0][1].to_script()) + 25 * 23 * largest_in + 4
        self.assertLess(max_size, 100000)

        # Impossible floors rejected at startup (both protocol ceilings and server max_clients).
        for tier in (token_tier(min_token_inputs=tt.MAX_TOKEN_TIER_FLOOR_TOKEN_INPUTS + 1),
                     token_tier(tt.WILDCARD_CATEGORY, min_fused_outputs=tt.MAX_TOKEN_TIER_FLOOR_FUSED_OUTPUTS + 1),
                     token_tier(max_units=1, min_fused_outputs=tt.MAX_PLAYERS * 3 + 1),
                     token_tier(quantum=1 << 60, max_units=1, min_fused_outputs=12)):
            with self.assertRaises(ValidationError):
                token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, (tier,))
        self.patch(server.Params, 'max_clients', 10)
        for tier in (token_tier(min_token_inputs=21),
                     token_tier(tt.WILDCARD_CATEGORY, min_fused_outputs=51),
                     token_tier(max_units=1, min_fused_outputs=31)):
            with self.assertRaisesRegex(ValueError, 'floors require'):
                token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, (tier,))

    def test_connection_caps_tls_and_wildcard_dynamic_pools(self):
        self.without_native_library()
        # Global max_connections and per-IP max_connections_per_ip reject excess sockets; closing frees a slot.
        for max_conn, per_ip, verify_reopen in ((2, None, True), (10, 2, False)):
            srv = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS)
            srv.max_connections = max_conn
            if per_ip is not None:
                srv.max_connections_per_ip = per_ip
                srv.exempt_loopback_connections = False
            srv.noisy = False
            srv.start()
            self.addCleanup(srv.join, 5)
            self.addCleanup(srv.stop)
            held = [socket.create_connection(('127.0.0.1', srv.port), timeout=5) for _ in range(2)]
            for s in held:
                self.addCleanup(s.close)
            self.wait_until(lambda s=srv: len(s.spawned_clients) == 2, 'server did not accept first 2 clients')
            extra = socket.create_connection(('127.0.0.1', srv.port), timeout=5)
            self.addCleanup(extra.close)
            self.assert_closed(extra, timeout=5)
            self.assertEqual(len(srv.spawned_clients), 2)
            if verify_reopen:
                held[0].close()
                self.wait_until(lambda s=srv: sum(1 for c in list(s.spawned_clients) if not c.dead) <= 1, 'slot not freed')
                fresh = open_connection('127.0.0.1', srv.port, conn_timeout=5, default_timeout=5)
                self.addCleanup(fresh.close)
                fresh.send_message(token_pb.ClientMessage(clienthello=token_pb.ClientHello(
                    version=tt.VERSION, genesis_hash=get_current_genesis_hash())).SerializeToString())
                reply, mtype = recv_pb(fresh, token_pb.ServerMessage, 'serverhello', timeout=5)
                self.assertEqual((mtype, tuple(reply.tiers)), ('serverhello', token_server.TOKEN_BCH_TIERS))

        # CovertServer enforces max_pings on TokenCovertServer.
        csrv = token_server.TokenCovertServer('127.0.0.1', TOKEN_TIER_A)
        csrv.max_pings = 2
        csrv.noisy = False
        csrv.start()
        self.addCleanup(csrv.join, 5)
        self.addCleanup(csrv.stop)
        cconn = open_connection('127.0.0.1', csrv.port, conn_timeout=5, default_timeout=5)
        self.addCleanup(cconn.close)
        ping = pb.CovertMessage(ping=pb.Ping()).SerializeToString()
        for _ in range(3):
            cconn.send_message(ping)
        err, mtype = recv_pb(cconn, pb.CovertResponse, 'error', timeout=5)
        self.assertEqual((mtype, err.message), ('error', 'too many pings'))

        # IPv6 /64 peers share identical ClientTag; native TLS sets covert_ssl=True and enforces handshake timeout.
        self.assertEqual(server.ClientTag(comms.address_key('2001:db8:1:2::1'), b'', 1),
                         server.ClientTag(comms.address_key('2001:db8:1:2::2'), b'', 1))

        tls_srv = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS, ssl_context=object())
        self.addCleanup(tls_srv.listensock.close)
        ctl = tls_srv.new_fusion(token_server.TokenTierPool(TIER, CATEGORY, Q), [])
        begin, init_hash = ctl.fusion_begin(b'fusion.example', 9000, 1700000000)
        self.assertTrue(begin.covert_ssl)
        self.assertEqual(init_hash, tt.calc_initial_hash(tt.VERSION, TIER, b'fusion.example', 9000, True,
                                                         1700000000, TOKEN_TIER_A))

        class SlowHandshakeSocket:
            def __init__(self, sock):
                self._sock = sock

            def setblocking(self, flag):
                self._sock.setblocking(flag)

            def settimeout(self, t):
                self._sock.settimeout(t)

            def fileno(self):
                return self._sock.fileno()

            def do_handshake(self):
                raise ssl.SSLWantReadError()

            def shutdown(self, how):
                self._sock.shutdown(how)

            def close(self):
                self._sock.close()

        class SlowSSLContext:
            def wrap_socket(self, sock, server_side=True, do_handshake_on_connect=True):
                assert server_side and not do_handshake_on_connect
                return SlowHandshakeSocket(sock)

        self.patch(comms.ClientHandlerThread, 'tls_handshake_timeout', 0.15)
        slow_srv = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, TOKEN_TIERS,
                                                  ssl_context=SlowSSLContext())
        slow_srv.noisy = False
        slow_srv.start()
        self.addCleanup(slow_srv.join, 5)
        self.addCleanup(slow_srv.stop)
        t0 = time.monotonic()
        stall_sock = socket.create_connection(('127.0.0.1', slow_srv.port), timeout=5)
        self.addCleanup(stall_sock.close)
        self.assert_closed(stall_sock, timeout=5)
        self.assertLess(time.monotonic() - t0, 2.0)

        with self.assertRaises(ValueError):
            token_server.TokenFusionServer(
                None, FakeNetwork(), '127.0.0.1', 0,
                [token_tier(CATEGORY, q) for q in range(1, tt.MAX_QUANTA_PER_CATEGORY + 2)])
        with self.assertRaises(ValueError):
            token_server.TokenFusionServer(
                None, FakeNetwork(), '127.0.0.1', 0,
                [token_tier(sha256(bytes([i, 9])), Q) for i in range(tt.MAX_SERVER_TOKEN_CATEGORIES + 1)])

        # Wildcard dynamic pools: materialization, global + per-IP category caps, pruning, and exempt_testnet flag.
        wc_q1 = token_tier(tt.WILDCARD_CATEGORY, Q)
        wc_q2 = token_tier(tt.WILDCARD_CATEGORY, 5 * Q, min_fused_outputs=46)
        with self.assertRaises(ValidationError):
            tt.check_token_tier(wc_q1)
        tt.check_token_tier(wc_q1, allow_wildcard=True)

        srv_wc = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, (TOKEN_TIER_C, wc_q1, wc_q2))
        self.addCleanup(srv_wc.listensock.close)
        srv_wc.max_dynamic_categories = 2
        self.assertEqual(len(srv_wc.server_hello('').token_tiers), 3)

        def join_wc(**fields):
            c = FakeClient()
            try:
                return srv_wc.pools_for(c, token_pb.JoinPools(**fields)), []
            except ValidationError as e:
                return None, [e.args[0]]

        self.assertEqual(join_wc(tiers=[TIER], token_tier_category=tt.WILDCARD_CATEGORY, token_tier_quanta=[Q]),
                         (None, ['Invalid CashTokenFusion category']))
        self.assertEqual(join_wc(tiers=[TIER], token_tier_category=OTHER_CATEGORY, token_tier_quanta=[Q]),
                         (None, ['Invalid CashTokenFusion quantum selected']))
        self.assertEqual(join_wc(tiers=[TIER], token_tier_category=OTHER_CATEGORY, token_tier_quanta=[100])[1], [])

        cat1, cat2, cat3 = sha256(b'dyn 1'), sha256(b'dyn 2'), sha256(b'dyn 3')
        pools1, errs1 = join_wc(tiers=[TIER], token_tier_category=cat1, token_tier_quanta=[Q])
        self.assertEqual(errs1, [])
        key1 = token_server.TokenTierPool(TIER, cat1, Q)
        pools1[key1].pool.add(FakeClient())
        pools2, errs2 = join_wc(tiers=[TIER], token_tier_category=cat2, token_tier_quanta=[5 * Q])
        self.assertEqual(errs2, [])
        key2 = token_server.TokenTierPool(TIER, cat2, 5 * Q)
        self.assertEqual(pools2[key2].fill_threshold, 10)
        pools2[key2].pool.add(FakeClient())

        self.assertEqual(join_wc(tiers=[TIER], token_tier_category=cat3, token_tier_quanta=[Q]),
                         (None, ['Too many active CashTokenFusion categories']))
        pools2[key2].pool.clear()
        pools3, errs3 = join_wc(tiers=[TIER], token_tier_category=cat3, token_tier_quanta=[Q])
        self.assertEqual(errs3, [])
        self.assertNotIn(key2, srv_wc.waiting_pools)

        ctl_wc = srv_wc.new_fusion(key1, [])
        self.assertEqual((ctl_wc.token_tier.category, ctl_wc.token_tier.quantum), (cat1, Q))
        tt.check_token_tier(ctl_wc.token_tier)

        srv_ip = token_server.TokenFusionServer(None, FakeNetwork(), '127.0.0.1', 0, (wc_q1,))
        self.addCleanup(srv_ip.listensock.close)
        for cat in (cat1, cat2):
            c = FakeClient(ip='203.0.113.5')
            pools = srv_ip.pools_for(c, token_pb.JoinPools(tiers=[TIER], token_tier_category=cat, token_tier_quanta=[Q]))
            pools[token_server.TokenTierPool(TIER, cat, Q)].pool.add(c)
        c3 = FakeClient(ip='203.0.113.5')
        with self.assertRaisesRegex(ValidationError, 'Too many active CashTokenFusion categories for your address'):
            srv_ip.pools_for(c3, token_pb.JoinPools(tiers=[TIER], token_tier_category=cat3, token_tier_quanta=[Q]))
        self.assertEqual(c3.errors, [])
        c_other = FakeClient(ip='203.0.113.6')
        self.assertIn(token_server.TokenTierPool(TIER, cat3, Q),
                      srv_ip.pools_for(c_other, token_pb.JoinPools(tiers=[TIER], token_tier_category=cat3,
                                                                   token_tier_quanta=[Q])))


class EndpointCase(Case):
    def setUp(self):
        for target, name, value in SHRUNK:
            self.patch(target, name, value)
        self.without_native_library()
        self.patch(token_server, 'TokenFusionController', Announced)
        self.patch(Announced, 'started', queue.Queue())
        self.chain = Chain()
        self.members = 0

    def start_server(self, players, token_tiers=TOKEN_TIERS, min_safe_clients=None):
        self.patch(server.Params, 'max_clients', players)
        if min_safe_clients is not None:
            self.patch(server.Params, 'min_safe_clients', min_safe_clients)
        self.srv = token_server.TokenFusionServer(None, self.chain, '127.0.0.1', 0, token_tiers)
        self.srv.noisy = False
        self.srv.start()
        self.addCleanup(self.srv.join, 5)
        self.addCleanup(self.srv.stop)
        self.port = self.srv.port

    def member(self, **kwargs):
        self.members += 1
        member = TokenMember('member %d' % self.members, self.port, self.chain, **kwargs)
        self.addCleanup(member.stop)
        member.start()
        return member

    def knock(self, **kwargs):
        member = self.member(fault='leave pool', **kwargs)
        member.join(20)
        self.assertFalse(member.is_alive())
        return member

    def finished(self, fusion, members, seconds=150):
        fusion.join(seconds)
        self.assertFalse(fusion.is_alive(), 'the fusion did not finish')
        for member in members:
            member.join(15)
            self.assertFalse(member.is_alive())


class TestTokenEndpoint(EndpointCase):

    def test_endpoint_floors_version_isolation_and_wait_timeout(self):
        # Custom floors raise only the token pool minimum.
        self.start_server(players=25, token_tiers=(token_tier(min_token_inputs=17),))
        member = self.knock(category=CATEGORY, quanta=[Q])
        self.assertEqual(member.statuses[0].token_tier_statuses[0].min_players, 9)
        self.assertEqual(self.knock().statuses[0].statuses[TIER].min_players, server.Params.min_clients)

        # Version isolation and invalid pool selection on token vs alpha13 endpoints.
        self.start_server(players=100)
        self.assertEqual(self.knock(version=Protocol.VERSION).server_error, 'Mismatched protocol version, please upgrade')
        for kwargs, reason in ((dict(tiers=[12345]), 'Invalid tier selected'),
                               (dict(tiers=[]), 'No tiers'),
                               (dict(category=CATEGORY), 'No CashTokenFusion quanta')):
            self.assertEqual(self.knock(**kwargs).server_error, reason)

        alpha13 = server.FusionServer(None, self.chain, '127.0.0.1', 0)
        alpha13.noisy = False
        alpha13.start()
        self.addCleanup(alpha13.join, 5)
        self.addCleanup(alpha13.stop)
        self.port = alpha13.port
        self.assertEqual(self.knock(category=CATEGORY, quanta=[Q]).server_error,
                         'Mismatched protocol version, please upgrade')
        self.assertEqual(self.knock(version=Protocol.VERSION, tiers=[12345]).server_error,
                         'Invalid tier selected: 12345')

        # Idle client waiting beyond max_wait_time is disconnected cleanly.
        self.patch(token_server.TokenFusionServer, 'max_wait_time', 0.25)
        self.start_server(players=100)
        idler = self.member(token_amount=4 * Q, token_sats=800, category=CATEGORY, quanta=[Q])
        idler.join(10)
        self.assertFalse(idler.is_alive())
        self.assertEqual(idler.server_error, 'waiting timeout')

    def test_token_fusion_with_liar_blamed_and_expelled(self):
        self.start_server(players=7)
        members = [self.member(token_amount=amount, token_sats=sats, category=CATEGORY, quanta=[Q])
                   for amount, sats in TOKEN_HOLDINGS]
        members.append(self.member(token_amount=4 * Q + 9, token_sats=800, category=CATEGORY, quanta=[Q],
                                   fault='false amount'))
        fusion = Announced.started.get(timeout=30)
        self.finished(fusion, members)
        honest, offender = members[:6], members[6]
        self.assertEqual(len(self.chain.rejected), 1)
        self.assertEqual([r for m in honest for r in m.rounds[0]['blames']],
                         ['input does not match blockchain: token amount mismatch'])
        self.assertTrue(offender.server_error.startswith('you provided a bad input: token amount mismatch'))
        self.assertEqual(len(self.chain.broadcast), 1)
        tx = self.chain.broadcast[0]
        self.assertTrue(tx.is_complete())
        self.assertEqual(tt.parse_fusion_op_return(tx.outputs()[0][1].script), (honest[0].last_hash, Q))
        for i, inp in enumerate(tx.inputs()):
            sig = bytes.fromhex(inp['signatures'][0])
            self.assertEqual(sig[-1], tt.SIGHASH_ALL_UTXOS)
            self.assertTrue(schnorr.verify(bytes.fromhex(inp['pubkeys'][0]), sig[:-1],
                                           tt.tx_sighash(tx, i, TOKEN_TIER_A)))
        token_outs = [(v, td) for (_t, _d, v), td in zip(tx.outputs(), tx.token_datas()) if td is not None]
        self.assertEqual(sum(td.amount for _v, td in token_outs), sum(a for a, _s in TOKEN_HOLDINGS))
        self.assertEqual(sum(1 for _v, td in token_outs if td.amount >= Q), 12)
        fee = sum(inp['value'] for inp in tx.inputs()) - sum(v for _t, _a, v in tx.outputs())
        self.assertGreaterEqual(fee, len(tx.serialize()) // 2)

    def test_below_floor_abandon_and_plain_round_on_token_endpoint(self):
        # Round below token floor abandons cleanly without broadcasting.
        with mock.patch.object(token_server.TokenFusionServer, 'ip_max_simul_fuse', lambda self, msg: 6):
            self.start_server(players=6)
            members = ([self.member(token_amount=a, token_sats=s, category=CATEGORY, quanta=[Q])
                        for a, s in TOKEN_HOLDINGS[:3]]
                       + [self.member(category=CATEGORY, quanta=[Q]) for _ in range(3)])
            fusion = Announced.started.get(timeout=30)
            self.finished(fusion, members, seconds=60)
        self.assertEqual([m.server_error for m in members], ['too few token components in this round'] * 6)
        self.assertEqual(self.chain.broadcast, [])

        # Plain BCH round on token endpoint enforces token_server min_excess_fee and emits plain FUZ\x00.
        self.start_server(players=7, min_safe_clients=6)
        plain_members = [self.member() for _ in range(6)]
        cheap = self.member(fault='cheap')
        fusion2 = Announced.started.get(timeout=30)
        self.finished(fusion2, plain_members + [cheap])
        self.assertEqual((cheap.excess, cheap.server_error),
                         (token_server.min_excess_fee() - 1, 'Validation error: bad excess fee'))
        self.assertEqual([m.outcome for m in plain_members], ['fused'] * 6)
        tx = self.chain.broadcast[0]
        self.assertEqual(tt.parse_fusion_op_return(tx.outputs()[0][1].script), (plain_members[0].last_hash, None))
        self.assertEqual([td for td in tx.token_datas() if td is not None], [])

    def test_duplicate_outpoint_self_blame_and_cross_client_neutral_abandon(self):
        # Single attacker submitting duplicate valid outpoints is routed to blame and expelled cleanly.
        self.patch(token_server.TokenFusionServer, 'ip_max_simul_fuse', lambda self, msg: 10)
        self.start_server(players=7)
        members = [self.member(token_amount=amount, token_sats=sats, category=CATEGORY, quanta=[Q])
                   for amount, sats in TOKEN_HOLDINGS]
        attacker = self.member(token_amount=4 * Q, token_sats=800, category=CATEGORY, quanta=[Q],
                               fault='dup_self')
        fusion = Announced.started.get(timeout=30)
        self.finished(fusion, members + [attacker])
        self.assertTrue(all(m.rounds[0]['skip_signatures'] for m in members))
        self.assertEqual([m.outcome for m in members], ['fused'] * 6)
        self.assertTrue(attacker.server_error and 'duplicate input outpoint' in attacker.server_error,
                        attacker.server_error)
        self.assertEqual((len(self.chain.broadcast), len(self.chain.rejected)), (1, 0))

        # Two distinct clients submitting the same valid UTXO abandon cleanly in round 1.
        self.chain.broadcast.clear()
        self.patch(token_server.TokenFusionServer, 'max_connections_per_ip', 10)
        self.start_server(players=8)
        shared_key = gen_keypair()[2]
        shared_txid = sha256(b'shared valid utxo').hex()
        self.chain.add_coin(shared_key, shared_txid, 0, 50000)
        shared_coin = ((shared_txid, 0), (shared_key, 50000, 0))
        honest = [self.member(token_amount=amount, token_sats=sats, category=CATEGORY, quanta=[Q])
                  for amount, sats in TOKEN_HOLDINGS]
        colluders = [self.member(token_amount=4 * Q, token_sats=800, category=CATEGORY, quanta=[Q],
                                 extra_coins=(shared_coin,)) for _ in range(2)]
        fusion2 = Announced.started.get(timeout=30)
        self.finished(fusion2, honest + colluders, seconds=60)
        self.assertEqual([len(m.rounds) for m in honest], [1] * 6)
        self.assertEqual([m.server_error for m in honest], ['unresolved duplicate input outpoint'] * 6)
        self.assertEqual(self.chain.broadcast, [])


if __name__ == '__main__':
    unittest.main()
