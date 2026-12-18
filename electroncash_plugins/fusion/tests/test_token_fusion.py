#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Fast, deterministic CI unit tests for CashTokenFusion."""

import hashlib
import random
import threading
import time
import unittest
from types import SimpleNamespace

from electroncash import schnorr, token
from electroncash.address import Address, OpCodes, ScriptOutput, hash160
from electroncash.bitcoin import int_to_bytes, var_int_bytes
from electroncash.transaction import TYPE_ADDRESS, TYPE_SCRIPT, Transaction

from .. import comms
from .. import fusion_pb2 as pb
from .. import fusion_token_pb2 as token_pb
from .. import server
from .. import token_client
from .. import token_protocol as tt
from .. import token_server
from .. import token_wallet
from ..plugin import FusionPlugin
from ..util import FusionError, gen_keypair, sha256
from ..validation import ValidationError


CATEGORY = hashlib.sha256(b'ci token category').digest()
OTHER_CATEGORY = hashlib.sha256(b'ci other category').digest()
Q = 1000
FEERATE = 1000
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def make_tier(category=CATEGORY, quantum=Q, **overrides):
    fields = dict(
        category=category, quantum=quantum, max_units=20, output_value=1000,
        min_token_inputs=6, min_fused_outputs=12, min_input_value=650, max_input_value=1500,
    )
    fields.update(overrides)
    return token_pb.TokenTier(**fields)


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _raiser(exc):
    def _raise(*_args, **_kwargs):
        raise exc
    return _raise


class _HashableObj(SimpleNamespace):
    __hash__ = object.__hash__
    __eq__ = object.__eq__


def _make_fuz_opret(quantum, session_hash=b'\x01' * 32):
    return (
        bytes([OpCodes.OP_RETURN, 4, *tt.TOKEN_FUSE_ID, 32])
        + session_hash
        + bytes([tt.QUANTUM_PUSH_LEN])
        + int(quantum).to_bytes(tt.QUANTUM_PUSH_LEN, 'big')
    )


def _make_stub_wallet(addrs=(), utxos=None, pub=None, fuse_depth=None):
    utxo_map = utxos or {}
    addr_list = list(addrs)
    pk_hex = pub.hex() if pub is not None else gen_keypair()[2].hex()
    return _HashableObj(
        lock=threading.RLock(),
        _token_fusions=[],
        transactions={},
        txo={},
        storage=SimpleNamespace(get=lambda k, d=None: (fuse_depth if fuse_depth is not None and k == token_wallet.FUSE_DEPTH_KEY else d)),
        frozen_addresses=set(),
        frozen_coins=set(),
        get_local_height=lambda: 200,
        is_coinbase_height_immature=lambda h, m: False,
        get_addresses=lambda: addr_list,
        get_addr_utxo=lambda a: utxo_map.get(a, {}),
        get_public_keys=lambda a: [pk_hex],
        is_mine=lambda a: a in addr_list,
    )


def _make_stub_tf(unfused=None, buckets=None, depth_fn=None, at_depth_fn=None, fusion_txids_fn=None):
    tf = token_wallet.TokenFusing(SimpleNamespace(config={}, lock=threading.RLock(), fusions={}))
    if unfused is not None:
        tf.unfused_token_coins = lambda w, cat: list(unfused)
    if buckets is not None:
        tf.bch_buckets = lambda w, min_depth=0, b=None: (b if b is not None else list(buckets))
    tf._coin_depth = depth_fn or (lambda w, c, t: 0)
    tf._at_depth = at_depth_fn or (lambda w, cs, d: True)
    tf.fusion_txids_for = fusion_txids_fn or (lambda w, cs: set())
    tf.plugin.is_fuz_address = lambda *a, **kw: False
    return tf


class _capture_fusion_gates:
    """Context manager driving Fusion.run_round with a controlled clock to capture real comp & sig pre_submit gates."""

    def __init__(self, pub, sec, addr, wallet, coin_txid):
        self.pub, self.sec, self.addr, self.wallet, self.coin_txid = pub, sec, addr, wallet, coin_txid

    def __enter__(self):
        from .. import fusion as fusion_mod
        self.fusion_mod = fusion_mod
        self.orig_fm, self.orig_fs = fusion_mod.time.monotonic, fusion_mod.time.sleep
        self.orig_bsr = fusion_mod.schnorr.BlindSignatureRequest
        fake_now = [100.0]

        class _FakeBSR:
            def __init__(self, *a): pass
            def get_request(self): return b'\x01' * 32
            def finalize(self, s, check=True): return b'\x02' * 64

        class _StopCap(Exception):
            pass

        fusion_mod.time.monotonic = lambda: fake_now[0]
        fusion_mod.time.sleep = lambda dt: fake_now.__setitem__(0, fake_now[0] + max(0.0, dt))
        fusion_mod.schnorr.BlindSignatureRequest = _FakeBSR

        fg = object.__new__(fusion_mod.Fusion)
        for attr, val in (('_sig_gate_lock', threading.Lock()), ('_comp_gate_lock', threading.Lock()),
                          ('_transport_lock', threading.Lock()), ('_stop_lock', threading.RLock()),
                          ('_sig_gate_open', False), ('_comp_gate_open', False),
                          ('_sig_inflight', 0), ('_comp_inflight', 0),
                          ('_sig_inflight_conns', {}), ('_comp_inflight_conns', {}),
                          ('stopping', False), ('stopping_if_not_running', False), ('stop_reason', 'stopped'),
                          ('_signatures_sent', False), ('_signed_txid', None),
                          ('require_confirmed_inputs', False), ('_checked_history_gen', {}),
                          ('status', ('running', '')), ('roundcount', 1), ('t_fusionbegin', None),
                          ('last_hash', b'\x00' * 32), ('round_time', 100), ('num_components', 1),
                          ('component_feerate', 1000), ('min_excess_fee', 12), ('max_excess_fee', 300000),
                          ('available_tiers', (10000,)), ('tier', 10000),
                          ('tier_outputs', {10000: [(10000, self.addr)]}),
                          ('safety_sum_in', 100000), ('safety_excess_fee', 100),
                          ('inputs', (((self.coin_txid, 0), (self.pub, 100000)),)),
                          ('coins', {(self.coin_txid, 0): (self.pub, 100000)}),
                          ('keypairs', {self.pub.hex(): (self.sec, True)}),
                          ('source_wallet_info', {self.wallet: ({f'{self.coin_txid}:0'}, {self.coin_txid}, set())}),
                          ('outputs', [(10000, self.addr)])):
            setattr(fg, attr, val)
        fg._sig_gate_cond = threading.Condition(fg._sig_gate_lock)
        fg._comp_gate_cond = threading.Condition(fg._comp_gate_lock)
        fg.print_error = fg.send = fg.check_commitments = fg.check_components = lambda *a, **kw: None
        fg.funds_recheck = lambda: (100000, 10000, 0)
        fg.gen_components = lambda n: (((b'm0',), (0,), (b'c0',), (pb.Proof(),), (b'\x01' * 32,)), 0, b'\x00' * 32)
        fg.tx_from_components = lambda *a: (SimpleNamespace(inputs=lambda: [{'pubkeys': [self.pub.hex()]}]), [0])
        fg.tx_sighash = lambda tx, i: b'\x22' * 32

        seq = [
            pb.StartRound(server_time=round(time.time()), round_pubkey=self.pub, blind_nonce_points=[self.pub]),
            pb.BlindSigResponses(scalars=[b'\x03' * 32]),
            pb.AllCommitments(initial_commitments=[b'm0']),
            pb.ShareCovertComponents(components=[b'c0'], skip_signatures=False),
        ]
        def _recv(*names, **kw):
            if 'sharecovertcomponents' in names:
                fake_now[0] = 119.5
            return seq.pop(0)
        fg.recv = _recv
        captured = {}
        def _sched(t, msgs, pre_submit=None):
            if isinstance(msgs[0], pb.CovertTransactionSignature):
                captured['sig'] = pre_submit
                raise _StopCap()
            captured['comp'] = pre_submit
        cov = SimpleNamespace(stopping=False, check_ok=lambda: None, check_connected=lambda: None,
                              set_stop_time=lambda t: None, check_done=lambda: None, schedule_submissions=_sched)
        try:
            fg.run_round(cov)
        except _StopCap:
            pass
        return fg, fake_now, captured['comp'], captured['sig']

    def __exit__(self, *a):
        self.fusion_mod.time.monotonic = self.orig_fm
        self.fusion_mod.time.sleep = self.orig_fs
        self.fusion_mod.schnorr.BlindSignatureRequest = self.orig_bsr


class TestTokenProtocolMathAndBounds(unittest.TestCase):

    def test_packed_pedersen_tier_bounds_and_host(self):
        # Canonical IPv4 / IPv6-/64 accounting keys and loopback classification.
        self.assertEqual(comms.address_key('203.0.113.7'), '203.0.113.7')
        self.assertEqual(comms.address_key('::ffff:203.0.113.7'), '203.0.113.7')
        self.assertEqual(comms.address_key('2001:db8:1:2::1'), '2001:db8:1:2::/64')
        self.assertEqual(comms.address_key('2001:db8:1:2::dead:beef'), '2001:db8:1:2::/64')
        self.assertEqual(comms.address_key('fe80::1%eth0'), 'fe80::/64')
        for loopback in ('127.0.0.1', '127.255.255.254', '::1', '::ffff:127.0.0.1'):
            self.assertTrue(comms.is_loopback_ip(loopback))
        for remote in ('203.0.113.7', '2001:db8::1', '::ffff:203.0.113.7'):
            self.assertFalse(comms.is_loopback_ip(remote))

        _priv, _pub_u, pub_c = gen_keypair()
        addr = Address.from_pubkey(pub_c)
        inp = token_pb.Component(salt_commitment=b'\x01' * 32)
        inp.input.prev_txid = b'\x02' * 32
        inp.input.prev_index = 0
        inp.input.pubkey = pub_c
        inp.input.amount = tt.MAX_MONEY
        inp.input.token.category = CATEGORY
        inp.input.token.amount = tt.MAX_TOKEN_AMOUNT

        out = token_pb.Component(salt_commitment=b'\x03' * 32)
        out.output.scriptpubkey = addr.to_script()
        out.output.amount = tt.MAX_MONEY
        out.output.token.category = CATEGORY
        out.output.token.amount = tt.MAX_TOKEN_AMOUNT

        c_in = tt.component_contrib(inp, tt.MAX_TOKEN_COMPONENT_FEERATE)
        c_out = tt.component_contrib(out, tt.MAX_TOKEN_COMPONENT_FEERATE)
        b_in = tt.component_bch_contrib(inp, tt.MAX_TOKEN_COMPONENT_FEERATE)
        b_out = tt.component_bch_contrib(out, tt.MAX_TOKEN_COMPONENT_FEERATE)
        self.assertEqual(c_in + c_out, b_in + b_out)
        worst_bch = 1000 * abs(b_out) + 25 * 300000
        worst_total = worst_bch + (1000 * tt.MAX_TOKEN_AMOUNT << tt.TOKEN_SHIFT)
        self.assertLess(worst_bch, 1 << tt.TOKEN_SHIFT)
        self.assertLess(worst_total, SECP256K1_ORDER)

        # Tier floor upper bounds and category-wide supply feasibility.
        max_q = tt.MAX_TOKEN_AMOUNT // 12
        tt.check_token_tier(make_tier(quantum=max_q, max_units=1, min_fused_outputs=12))
        for bad_q in (1 << 60, max_q + 1):
            with self.assertRaisesRegex(ValidationError, 'maximum token supply'):
                tt.check_token_tier(make_tier(quantum=bad_q, max_units=1, min_fused_outputs=12))
        for bad in (
            make_tier(min_token_inputs=5),
            make_tier(min_token_inputs=tt.MAX_TOKEN_TIER_FLOOR_TOKEN_INPUTS + 1),
            make_tier(min_fused_outputs=11),
            make_tier(min_fused_outputs=tt.MAX_TOKEN_TIER_FLOOR_FUSED_OUTPUTS + 1),
            make_tier(max_units=1, min_fused_outputs=76),
        ):
            with self.assertRaisesRegex(ValidationError, 'bad CashTokenFusion floors'):
                tt.check_token_tier(bad)

        # Local vs remote host classification.
        for local in ('localhost', 'LOCALHOST', '127.0.0.1', '127.0.0.2', '::1', '[::1]', '::ffff:127.0.0.1'):
            self.assertTrue(tt.is_local_host(local), local)
        for remote in ('', '192.168.1.1', '10.0.0.1', 'tokenfusion.pat.mn', '2001:db8::1', '[2001:db8::1]'):
            self.assertFalse(tt.is_local_host(remote), remote)

        # Token splitting preserves exact quanta and remainders.
        tier = make_tier()
        fused, remainders = tt.split_token_amounts([7 * Q + 13, 4 * Q + 29], tier, random.Random(42))
        self.assertEqual(sorted(remainders), [13, 29])
        self.assertEqual(sum(fused), 11 * Q)
        tt.check_own_tokens([7 * Q + 13, 4 * Q + 29], fused + remainders, tier)


class TestIndependentSighashUtxosVectors(unittest.TestCase):
    """Independent byte-level verification of BCH SIGHASH_ALL|UTXOS|FORKID (0x61)."""

    def _independent_preimage(self, tx, i, n_hash_type=0x61):
        """Construct the BIP143 + CashTokens SIGHASH_UTXOS preimage directly from CHIP rules."""
        ins = tx.inputs()
        outs = tx.outputs()
        tds = tx.token_datas()

        def ser_outpoint(txin):
            return bytes.fromhex(txin['prevout_hash'])[::-1] + int_to_bytes(txin['prevout_n'], 4)

        def ser_token_prefix(td):
            if td is None:
                return b''
            return b'\xef' + td.id + bytes([td.bitfield]) + var_int_bytes(td.amount)

        def ser_txout(value, spk, td):
            wspk = ser_token_prefix(td) + spk
            return int_to_bytes(value, 8) + var_int_bytes(len(wspk)) + wspk

        hash_prevouts = dsha256(b''.join(ser_outpoint(txin) for txin in ins))
        hash_utxos = dsha256(b''.join(
            ser_txout(txin['value'], txin['address'].to_script(), txin.get('token_data'))
            for txin in ins
        ))
        hash_sequence = dsha256(b''.join(int_to_bytes(txin['sequence'], 4) for txin in ins))
        hash_outputs = dsha256(b''.join(
            ser_txout(val, dest.to_script() if typ == TYPE_ADDRESS else dest.script, td)
            for (typ, dest, val), td in zip(outs, tds)
        ))

        cur = ins[i]
        spk = cur['address'].to_script()
        return (
            int_to_bytes(tx.version, 4)
            + hash_prevouts
            + hash_utxos
            + hash_sequence
            + ser_outpoint(cur)
            + ser_token_prefix(cur.get('token_data'))
            + var_int_bytes(len(spk)) + spk
            + int_to_bytes(cur['value'], 8)
            + int_to_bytes(cur['sequence'], 4)
            + hash_outputs
            + int_to_bytes(tx.locktime, 4)
            + int_to_bytes(n_hash_type, 4)
        )

    def test_mixed_token_and_plain_inputs_and_cache_invalidation(self):
        sec0, _u0, pub0 = gen_keypair()
        sec1, _u1, pub1 = gen_keypair()
        addr0 = Address.from_pubkey(pub0)
        addr1 = Address.from_pubkey(pub1)
        out_addr = Address.from_P2PKH_hash(hash160(b'recipient'))
        tier = make_tier()

        c0 = token_pb.Component(salt_commitment=b'\x10' * 32)
        c0.input.prev_txid = bytes(range(1, 33))
        c0.input.prev_index = 2
        c0.input.pubkey = pub0
        c0.input.amount = 1000
        c0.input.token.category = CATEGORY
        c0.input.token.amount = 5 * Q

        c1 = token_pb.Component(salt_commitment=b'\x11' * 32)
        c1.input.prev_txid = bytes(range(33, 65))
        c1.input.prev_index = 0
        c1.input.pubkey = pub1
        c1.input.amount = 25000

        o0 = token_pb.Component(salt_commitment=b'\x12' * 32)
        o0.output.scriptpubkey = out_addr.to_script()
        o0.output.amount = 1000
        o0.output.token.category = CATEGORY
        o0.output.token.amount = 5 * Q

        o1 = token_pb.Component(salt_commitment=b'\x13' * 32)
        o1.output.scriptpubkey = addr1.to_script()
        o1.output.amount = 20000

        session_hash = sha256(b'sighash-vector-session')
        tx, _ = tt.tx_from_components([c.SerializeToString() for c in (c0, c1, o0, o1)], session_hash, tier)

        for idx, (sec, pub) in enumerate(((sec0, pub0), (sec1, pub1))):
            expected_preimage = self._independent_preimage(tx, idx, 0x61)
            expected_digest = dsha256(expected_preimage)
            self.assertEqual(tt.serialize_preimage_bytes(tx, idx, 0x61, use_cache=False), expected_preimage)
            self.assertEqual(tt.serialize_preimage_bytes(tx, idx, 0x61, use_cache=True), expected_preimage)
            self.assertEqual(tt.tx_sighash(tx, idx, tier, use_cache=True), expected_digest)
            sig = schnorr.sign(sec, expected_digest)
            self.assertTrue(schnorr.verify(pub, sig, expected_digest))

        # Mutating spent UTXO metadata + invalidate_common_sighash_cache updates hashUtxos
        before = tt.tx_sighash(tx, 1, tier, use_cache=True)
        tx.inputs()[0]['token_data'] = tt.fungible(CATEGORY, 6 * Q)
        tx.invalidate_common_sighash_cache()
        after = tt.tx_sighash(tx, 1, tier, use_cache=True)
        self.assertNotEqual(before, after)
        self.assertEqual(after, dsha256(self._independent_preimage(tx, 1, 0x61)))


class TestElectrumxErrorClassification(unittest.TestCase):

    def test_electrumx_error_classification_and_interface_switch_cache(self):
        # electrum_supports_tokens requires explicit cashtokens: True.
        self.assertTrue(tt.electrum_supports_tokens({'cashtokens': True}))
        self.assertFalse(tt.electrum_supports_tokens({'cashtokens': False, 'protocol_max': '1.5.0'}))
        self.assertFalse(tt.electrum_supports_tokens({'protocol_max': '1.5.3'}))

        _sec, _u, pub = gen_keypair()
        txid_bytes = bytes(range(10, 42))
        txid_hex = txid_bytes[::-1].hex()
        inp = token_pb.InputComponent(prev_txid=txid_bytes, prev_index=0, pubkey=pub, amount=1000)
        inp.token.category = CATEGORY
        inp.token.amount = Q

        def make_tx_err_net(tx_get_err):
            class Net:
                interface = SimpleNamespace(_cashtokens_supported=True)

                def synchronous_get(self, req, timeout=5):
                    method, _params = req
                    if method == 'blockchain.scripthash.listunspent':
                        raise RuntimeError('listunspent timeout')
                    if method == 'blockchain.transaction.get':
                        raise RuntimeError(tx_get_err)
                    raise AssertionError(method)
            return Net()

        # JSON-RPC -32601 "Method not found" and generic errors must NOT raise ValidationError.
        for indeterminate_err in (
            "Error: {'code': -32601, 'message': 'Method not found'}",
            'daemon not found',
            'session not found',
        ):
            with self.assertRaises(RuntimeError):
                tt.check_input_electrumx(make_tx_err_net(indeterminate_err), inp)
        for missing_err in ('No such mempool or blockchain transaction', 'transaction not found'):
            with self.assertRaises(ValidationError):
                tt.check_input_electrumx(make_tx_err_net(missing_err), inp)

        # Bare -5 and txindex errors are indeterminate; structured server_msg text is inspected.
        self.assertFalse(tt._is_missing_tx_error(RuntimeError({'code': -32601, 'message': 'unknown'})))
        self.assertFalse(tt._is_missing_tx_error(RuntimeError({'code': -5, 'message': 'Use -txindex to enable'})))
        self.assertFalse(tt._is_missing_tx_error(SimpleNamespace(server_msg={'code': -5})))
        self.assertTrue(tt._is_missing_tx_error(
            RuntimeError({'code': -5, 'message': 'No such mempool or blockchain transaction'})
        ))
        self.assertTrue(tt._is_missing_tx_error(
            SimpleNamespace(server_msg={'code': -5, 'message': 'Transaction not found'})
        ))
        self.assertFalse(tt._is_missing_tx_error(SimpleNamespace(server_msg={'code': -32601})))
        self.assertFalse(tt._is_missing_tx_error(RuntimeError('connection reset')))

        # Mid-call interface switch raises UnexpectedServerResponse and never caches on either interface.
        iface1 = SimpleNamespace()
        iface2 = SimpleNamespace()

        class SwitchingNet:
            interface = iface1

            def synchronous_get(self, req, timeout=5):
                self.interface = iface2
                return {'cashtokens': True}

        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(SwitchingNet())
        self.assertFalse(hasattr(iface1, '_cashtokens_supported'))
        self.assertFalse(hasattr(iface2, '_cashtokens_supported'))

        def make_bad_net(reply, switch_on_list=False, tx_reply=None):
            i1 = SimpleNamespace(_cashtokens_supported=True)
            i2 = SimpleNamespace(_cashtokens_supported=False)

            class Net:
                interface = i1

                def synchronous_get(self, req, timeout=5):
                    method, _params = req
                    if method == 'blockchain.scripthash.listunspent':
                        if switch_on_list:
                            self.interface = i2
                        if isinstance(reply, Exception):
                            raise reply
                        return reply
                    if method == 'blockchain.transaction.get':
                        return tx_reply
                    raise AssertionError(method)
            return Net()

        # Malformed replies, invalid hex/ranges, switches, and expired deadlines are indeterminate.
        for bad_reply in (
            {}, 'not-a-list', [{'bad': 1}],
            [{'tx_hash': 'zz' * 32, 'tx_pos': 0, 'height': 10, 'value': 1000}],
            [{'tx_hash': txid_hex, 'tx_pos': 0, 'height': -1, 'value': 1000}],
            [{'tx_hash': txid_hex, 'tx_pos': 0, 'height': 10, 'value': -5}],
        ):
            with self.assertRaises(tt.UnexpectedServerResponse):
                tt.check_input_electrumx(make_bad_net(bad_reply), inp)
        cat_hex = CATEGORY[::-1].hex()
        tt.check_input_electrumx(
            make_bad_net([{'tx_hash': txid_hex.upper(), 'tx_pos': 0, 'height': 10, 'value': 1000,
                           'token_data': {'category': cat_hex, 'amount': str(Q)}}]),
            inp,
        )
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.check_input_electrumx(make_bad_net([], switch_on_list=True), inp)
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.check_input_electrumx(make_bad_net([]), inp, timeout=0)
        for bad_tx in (
            {'txid': txid_hex},
            {'txid': '00' * 32, 'confirmations': 5, 'vout': []},
            {'txid': txid_hex, 'blockhash': '11' * 32, 'vout': []},
            {'txid': txid_hex, 'confirmations': 5, 'vout': [{'n': 'bad'}]},
        ):
            with self.assertRaises(tt.UnexpectedServerResponse):
                tt.check_input_electrumx(make_bad_net(RuntimeError('timeout'), tx_reply=bad_tx), inp)


class TestServerConcurrencyIPv6AndBlame(unittest.TestCase):

    def _make_server(self, tiers=None):
        orig_check = server.compatibility.check
        server.compatibility.check = lambda: None
        self.addCleanup(setattr, server.compatibility, 'check', orig_check)
        net = SimpleNamespace(interface=SimpleNamespace(_cashtokens_supported=True))
        srv = token_server.TokenFusionServer(None, net, '127.0.0.1', 0, tiers or (make_tier(),))
        self.addCleanup(srv.listensock.close)
        return srv

    def test_pools_for_and_ipv6_wildcard_caps(self):
        srv = self._make_server()
        c = SimpleNamespace(ip='203.0.113.10', errors=[])
        c.error = lambda msg: c.errors.append(msg)
        with self.assertRaisesRegex(ValidationError, 'Invalid tier selected'):
            srv.pools_for(c, token_pb.JoinPools(tiers=[99999]))
        self.assertEqual(c.errors, [])

        # Concurrency check: blocking client.send inside new_client_job error path does not hold srv.lock.
        sending = threading.Event()
        release = threading.Event()
        recv_msgs = iter([
            token_pb.ClientHello(version=tt.VERSION, genesis_hash=b''),
            token_pb.JoinPools(tiers=[99999]),
        ])

        class StalledClient:
            connection = SimpleNamespace(socket=SimpleNamespace(getpeername=lambda: ('127.0.0.1', 12345)))

            def recv(self, *names, timeout=None):
                return next(recv_msgs)

            def send(self, msg, timeout=None):
                pass

            def error(self, msg):
                sending.set()
                release.wait(timeout=5)
                raise FusionError('Rejected client: ' + msg)

            def print_error(self, *a):
                pass

        worker = threading.Thread(target=lambda: self._run_expect_fusion_error(srv, StalledClient()))
        worker.start()
        self.assertTrue(sending.wait(timeout=5), 'stalled error path did not execute')
        acquired = srv.lock.acquire(blocking=False)
        try:
            self.assertTrue(acquired, 'srv.lock was held during blocking client.error()')
        finally:
            if acquired:
                srv.lock.release()
            release.set()
            worker.join(timeout=5)

        # IPv6 loopback is exempt while remote /64 peers share the per-IP dynamic category cap.
        class Peer:
            def __init__(self, ip, ip_key, ip_exempt=None):
                self.ip = ip
                self._ip_key = ip_key
                self._ip_exempt = ip_exempt

        wc = make_tier(category=tt.WILDCARD_CATEGORY)
        srv_wc = self._make_server(tiers=(wc,))
        cats = [sha256(f'ipv6-cat-{i}'.encode()) for i in range(4)]
        for i, cat in enumerate(cats):
            peer = Peer('::1' if i % 2 == 0 else '::ffff:127.0.0.1', '::/64')
            pools = srv_wc.pools_for(peer, token_pb.JoinPools(tiers=[10000], token_tier_category=cat, token_tier_quanta=[Q]))
            pools[token_server.TokenTierPool(10000, cat, Q)].pool.add(peer)

        srv2 = self._make_server(tiers=(wc,))
        for cat, ip in ((cats[0], '2001:db8:1:2::1'), (cats[1], '2001:db8:1:2::2')):
            peer = Peer(ip, '2001:db8:1:2::/64', ip_exempt=False)
            pools = srv2.pools_for(peer, token_pb.JoinPools(tiers=[10000], token_tier_category=cat, token_tier_quanta=[Q]))
            pools[token_server.TokenTierPool(10000, cat, Q)].pool.add(peer)
        c3 = Peer('2001:db8:1:2::3', '2001:db8:1:2::/64', ip_exempt=False)
        with self.assertRaisesRegex(ValidationError, 'Too many active CashTokenFusion categories for your address'):
            srv2.pools_for(c3, token_pb.JoinPools(tiers=[10000], token_tier_category=cats[2], token_tier_quanta=[Q]))

    def _run_expect_fusion_error(self, srv, client):
        try:
            srv.new_client_job(client)
        except FusionError:
            pass

    def test_round_exhaustion_is_aligned_and_neutral_without_restart_on_final_round(self):
        self.assertEqual(token_server.TokenFusionController.max_rounds, token_client.TokenFusion.max_rounds)
        self.assertEqual(token_server.TokenFusionController.max_rounds, 6)

        class DummyClient:
            def __init__(self, key):
                self.dead = False
                self.killed = []
                self.sent = []

            def addjob(self, fn, *args):
                if fn is server.clientjob_send:
                    self.sent.append(args[0])

            def kill(self, reason=None):
                self.dead = True
                self.killed.append(reason)

        class DummyCovert:
            host = '127.0.0.1'
            port = 12345
            noisy = False
            def start(self): pass
            def reset(self): pass
            def stop(self): pass

        clients = [DummyClient(f'203.0.113.{i}') for i in range(6)]
        ctl = token_server.TokenFusionController(
            SimpleNamespace(), 10000, clients, '127.0.0.1', token_tier=make_tier(),
        )
        rounds_seen = []
        ctl.new_covert_server = lambda: DummyCovert()

        def _fake_round(_cs):
            rounds_seen.append(1)
            return False

        ctl.run_round = _fake_round

        orig_warmup = server.Protocol.WARMUP_TIME
        server.Protocol.WARMUP_TIME = 0
        try:
            ctl.run()
        finally:
            server.Protocol.WARMUP_TIME = orig_warmup

        self.assertEqual(len(rounds_seen), 6)
        for c in clients:
            restarts = [m for m in c.sent if isinstance(m, pb.RestartRound)]
            self.assertEqual(len(restarts), 5)  # RestartRound sent after rounds 1..5, never after round 6
            self.assertEqual(c.killed, ['too many failed rounds'])

    def test_dynamic_pool_keys_and_tracked_waiting_pool_cleanup(self):
        srv = self._make_server(tiers=(make_tier(category=tt.WILDCARD_CATEGORY),))

        class StubClient:
            def __init__(self, ip):
                self.ip = ip
                self.tags = []
                self.start_ev = threading.Event()

        c1 = StubClient('203.0.113.21')
        c2 = StubClient('203.0.113.22')
        join = token_pb.JoinPools(tiers=[10000], token_tier_category=OTHER_CATEGORY, token_tier_quanta=[Q])
        pools = srv.pools_for(c1, join)
        dyn_key = token_server.TokenTierPool(10000, OTHER_CATEGORY, Q)
        self.assertIn(dyn_key, srv._dynamic_keys)
        self.assertIn(dyn_key, pools)

        # Track joined pools on c1 and verify start_fuse removes c1 only from its tracked pools.
        other_pool = server.WaitingPool(6, 2)
        other_pool.add(c2)
        other_removes = []
        orig_other_remove = other_pool.remove

        def _track_remove(cl):
            other_removes.append(cl)
            return orig_other_remove(cl)

        other_pool.remove = _track_remove
        other_key = token_server.TokenTierPool(10000, CATEGORY, Q)
        srv.waiting_pools[other_key] = other_pool

        dyn_pool = pools[dyn_key]
        c1._waiting_pools = pools
        dyn_pool.add(c1)

        # Call real start_fuse with a stub new_fusion so no network threads spawn.
        started = []
        class _StubFusion:
            def __init__(self, tier, clients):
                self._tier, self._clients = tier, list(clients)
            def start(self):
                started.append((self._tier, self._clients))
        srv.new_fusion = lambda tier, clients: _StubFusion(tier, clients)
        self.assertEqual(srv.start_fuse(dyn_key), 1)
        self.assertEqual(len(started), 1)
        self.assertTrue(c1.start_ev.is_set())
        self.assertIsNone(c1._waiting_pools)
        self.assertEqual(other_removes, [])
        self.assertIn(c2, other_pool.pool)
        self.assertNotIn(dyn_key, srv._dynamic_keys)
        self.assertNotIn(dyn_key, srv.waiting_pools)

    def test_blame_closure_duplicate_neutrality_and_commit_ordering(self):
        # Deterministic in-process check that commitment fields are set before collector.add,
        # late blame workers cannot kill clients after gather closes, and an unresolved
        # duplicate abandons neutrally even when an unrelated client dies.
        pub = gen_keypair()[2]
        txid_dup = bytes(range(1, 33))
        comp_dup1 = token_pb.Component(salt_commitment=b'\x01' * 32)
        comp_dup1.input.prev_txid = txid_dup
        comp_dup1.input.prev_index = 0
        comp_dup1.input.pubkey = pub
        comp_dup1.input.amount = 1000
        comp_dup2 = token_pb.Component(salt_commitment=b'\x02' * 32)
        comp_dup2.input.prev_txid = txid_dup
        comp_dup2.input.prev_index = 0
        comp_dup2.input.pubkey = pub
        comp_dup2.input.amount = 1000

        orig_vals = (
            server.Params.num_components, server.Params.min_safe_clients,
            server.Protocol.T_START_COMPS, server.Protocol.TS_EXPECTING_COVERT_COMPONENTS,
            server.Protocol.TS_EXPECTING_COMMITMENTS, server.Protocol.STANDARD_TIMEOUT,
            server.Protocol.BLAME_VERIFY_TIME, server.ResultsCollector,
        )

        def run_case(late_kill=False, unrelated_dead=False):
            seen_pre_add_fields = []
            worker_entered = threading.Event()
            release_worker = threading.Event()
            worker_threads = []

            class CheckingCollector(orig_vals[7]):
                def add(self, result):
                    if isinstance(result, tuple) and len(result) == 3:
                        c_obj = result[0]
                        seen_pre_add_fields.append(
                            (hasattr(c_obj, 'blind_sig_requests'), hasattr(c_obj, 'random_number_commitment'))
                        )
                    return super().add(result)

            blamed_once = threading.Lock()
            blamed_sent = [False]
            all_commits_seen = []

            class InMemClient:
                def __init__(self, idx):
                    self.idx = idx
                    self.dead = False
                    self.killed = []
                    self.seed = bytes([idx + 1]) * 32
                    self.proofs_rcvd = []

                def addjob(self, fn, *args):
                    t = threading.Thread(target=fn, args=(self, *args), daemon=True)
                    worker_threads.append(t)
                    t.start()
                    return True

                def send(self, msg, timeout=None):
                    if isinstance(msg, pb.TheirProofsList):
                        self.proofs_rcvd = list(msg.proofs)

                def recv(self, *names, timeout=None):
                    if 'playercommit' in names:
                        return pb.PlayerCommit(
                            initial_commitments=[bytes([self.idx, 0]), bytes([self.idx, 1])],
                            excess_fee=100,
                            blind_sig_requests=[b'\x01' * 32, b'\x02' * 32],
                            random_number_commitment=sha256(self.seed),
                        )
                    if 'myproofslist' in names:
                        return pb.MyProofsList(encrypted_proofs=[b'p0', b'p1'], random_number=self.seed)
                    if 'blames' in names:
                        # Pick exactly one proof whose source commitment belongs to client 0 or 1 (never client 2)
                        # so routing is 100% deterministic regardless of commitment shuffle / round_time.
                        for pos, pr in enumerate(self.proofs_rcvd):
                            if all_commits_seen and all_commits_seen[pr.src_commitment_idx][0] != 2:
                                with blamed_once:
                                    if not blamed_sent[0]:
                                        blamed_sent[0] = True
                                        return pb.Blames(blames=[pb.Blames.BlameProof(which_proof=pos, blame_reason='check')])
                        return pb.Blames(blames=[])
                    raise AssertionError(names)

                def kill(self, reason=None):
                    self.dead = True
                    self.killed.append(reason)

                def error(self, msg):
                    self.dead = True
                    raise FusionError(msg)

            extra_inps = []
            for k in range(3):
                c_ex = token_pb.Component(salt_commitment=bytes([0x10 + k]) * 32)
                c_ex.input.prev_txid = bytes([0x30 + k]) * 32
                c_ex.input.prev_index = k
                c_ex.input.pubkey = pub
                c_ex.input.amount = 1000
                extra_inps.append(c_ex.SerializeToString())
            blanks = [token_pb.Component(salt_commitment=bytes([0x40 + k]) * 32, blank=token_pb.BlankComponent()).SerializeToString()
                      for k in range(4)]

            class StubCovert:
                def start_components(self, *a): pass
                def end_components(self):
                    base = {comp_dup1.SerializeToString(): (('i', 1), 0)}
                    if unrelated_dead:
                        base[comp_dup2.SerializeToString()] = (('i', 2), 0)
                        for idx_e, ser in enumerate(extra_inps):
                            base[ser] = (('i', 10 + idx_e), 0)
                        for idx_b, ser in enumerate(blanks[:3]):
                            base[ser] = (('b', idx_b), 0)
                    else:
                        for idx_e, ser in enumerate(extra_inps):
                            base[ser] = (('i', 10 + idx_e), 0)
                        for idx_b, ser in enumerate(blanks):
                            base[ser] = (('b', idx_b), 0)
                    return base

            clients = [InMemClient(0), InMemClient(1), InMemClient(2), InMemClient(3)]
            ctl = token_server.TokenFusionController(
                SimpleNamespace(), 10000, clients, '127.0.0.1', token_tier=make_tier(),
            )
            ctl.last_hash = b'\x00' * 32
            ctl.check_playercommit = lambda msg: [
                SimpleNamespace(salted_component_hash=sha256(c)) for c in msg.initial_commitments
            ]
            def _capture_sendall(msg, *a, **kw):
                if isinstance(msg, pb.AllCommitments):
                    all_commits_seen[:] = list(msg.initial_commitments)
            ctl.sendall = _capture_sendall
            ctl.validate_blame = lambda *a, **kw: comp_dup1.input

            def fake_check_input(inp, timeout=5):
                if late_kill:
                    worker_entered.set()
                    release_worker.wait(timeout=5)
                    raise ValidationError('late bad input')
                if unrelated_dead:
                    clients[2].dead = True  # unrelated client dies while duplicate lookup is indeterminate
                    raise RuntimeError('electrumx timeout')

            ctl.check_input = fake_check_input

            server.Params.num_components = 2
            server.Params.min_safe_clients = 2
            server.Protocol.T_START_COMPS = 0.0
            server.Protocol.TS_EXPECTING_COVERT_COMPONENTS = 0.01
            server.Protocol.TS_EXPECTING_COMMITMENTS = 1.0
            server.Protocol.STANDARD_TIMEOUT = 0.08
            server.Protocol.BLAME_VERIFY_TIME = 0.08
            server.ResultsCollector = CheckingCollector
            try:
                if unrelated_dead:
                    with self.assertRaisesRegex(FusionError, 'unresolved duplicate input outpoint'):
                        ctl.run_round(StubCovert())
                else:
                    ctl.run_round(StubCovert())
                    # Wait for late worker to wake up after gather closed and verify zero kills.
                    self.assertTrue(worker_entered.wait(timeout=2))
                    release_worker.set()
                    for t in worker_threads:
                        t.join(timeout=2)
                    self.assertTrue(all(not c.dead and not c.killed for c in clients))
                # Every commitment published after blind_sig_requests and random_number_commitment were set.
                self.assertEqual(seen_pre_add_fields, [(True, True)] * 4)
            finally:
                release_worker.set()
                for t in worker_threads:
                    t.join(timeout=2)
                (server.Params.num_components, server.Params.min_safe_clients,
                 server.Protocol.T_START_COMPS, server.Protocol.TS_EXPECTING_COVERT_COMPONENTS,
                 server.Protocol.TS_EXPECTING_COMMITMENTS, server.Protocol.STANDARD_TIMEOUT,
                 server.Protocol.BLAME_VERIFY_TIME, server.ResultsCollector) = orig_vals

        run_case(late_kill=True)
        run_case(unrelated_dead=True)


class TestWalletSafetyCompactionIdentitiesAndTor(unittest.TestCase):

    def _build_wallet_and_compact_token_fusion_tx(self):
        _s1, _u1, pub1 = gen_keypair()
        _s2, _u2, pub2 = gen_keypair()
        mine_addr = Address.from_pubkey(pub1)
        out_fused_addr = Address.from_pubkey(pub2)
        out_rem_addr = Address.from_P2PKH_hash(hash160(b'rem'))
        out_bch_addr = Address.from_P2PKH_hash(hash160(b'bch'))
        opret = bytes([OpCodes.OP_RETURN, 4, *tt.TOKEN_FUSE_ID, 32]) + bytes(32) + bytes([8]) + Q.to_bytes(8, 'big')

        inp = dict(
            address=mine_addr, prevout_hash='11' * 32, prevout_n=0, num_sig=1,
            signatures=['00' * 64 + '61'], type='p2pkh', x_pubkeys=[pub1.hex()],
            pubkeys=[pub1.hex()], sequence=0xffffffff, value=1000,
        )
        foreign_pub = gen_keypair()[2]
        foreign_addr = Address.from_pubkey(foreign_pub)
        foreign_inputs = [
            dict(
                address=foreign_addr, prevout_hash=f'{i + 0x20:02x}' * 32, prevout_n=i, num_sig=1,
                signatures=['00' * 64 + '61'], type='p2pkh', x_pubkeys=[foreign_pub.hex()],
                pubkeys=[foreign_pub.hex()], sequence=0xffffffff, value=1000,
            )
            for i in range(6)
        ]
        foreign_outs = [(TYPE_ADDRESS, foreign_addr, 1000) for _ in range(11)]
        foreign_tds = [tt.fungible(CATEGORY, Q) for _ in range(11)]
        tx_full = Transaction.from_io(
            [inp] + foreign_inputs,
            [
                (TYPE_SCRIPT, ScriptOutput(opret), 0),
                (TYPE_ADDRESS, out_fused_addr, 1000),
                (TYPE_ADDRESS, out_rem_addr, 1000),
                (TYPE_ADDRESS, out_bch_addr, 10000),
            ] + foreign_outs,
            token_datas=[None, tt.fungible(CATEGORY, 3 * Q), tt.fungible(CATEGORY, 7), None] + foreign_tds,
            sign_schnorr=True,
        )
        txid = tx_full.txid()
        compact = Transaction(tx_full.serialize())
        self.assertTrue(compact.is_memory_compact())

        plain_full = Transaction.from_io(
            [inp], [(TYPE_ADDRESS, out_bch_addr, 9000)], token_datas=[None], sign_schnorr=True,
        )
        plain_txid = plain_full.txid()
        plain_tx = Transaction(plain_full.serialize())
        self.assertTrue(plain_tx.is_memory_compact())

        wallet = SimpleNamespace(
            transactions={txid: compact, plain_txid: plain_tx},
            _cashfusion_is_fuz_txid_cache={},
            _cashfusion_address_cache={},
            is_mine=lambda a: a == mine_addr,
            print_error=lambda *a: None,
        )
        fused_coin = dict(prevout_hash=txid, prevout_n=1, address=out_fused_addr, token_data=tt.fungible(CATEGORY, 3 * Q))
        rem_coin = dict(prevout_hash=txid, prevout_n=2, address=out_rem_addr, token_data=tt.fungible(CATEGORY, 7))
        bch_coin = dict(prevout_hash=txid, prevout_n=3, address=out_bch_addr, token_data=None)
        plain_coin = dict(prevout_hash=plain_txid, prevout_n=0, address=out_bch_addr, token_data=None)
        return wallet, compact, plain_tx, fused_coin, rem_coin, bch_coin, plain_coin

    def test_compact_transactions_stay_compact_and_sibling_order_independent(self):
        # Order 1: fused first (populates txid cache = 0), then remainder, then plain BCH
        w, compact, plain_tx, fused, rem, bch, plain = self._build_wallet_and_compact_token_fusion_tx()
        self.assertTrue(FusionPlugin.is_fuz_coin(w, fused))
        self.assertFalse(FusionPlugin.is_fuz_coin(w, rem))
        self.assertEqual(FusionPlugin.get_coin_fuz_count(w, fused), 1)
        self.assertEqual(FusionPlugin.get_coin_fuz_count(w, rem), 0)
        self.assertTrue(FusionPlugin.is_fuz_coin(w, bch))
        self.assertFalse(FusionPlugin.is_fuz_coin(w, plain))
        self.assertTrue(compact.is_memory_compact())
        self.assertTrue(plain_tx.is_memory_compact())

        # Removing a tx from wallet.transactions must evict any cached token-fusion entry.
        fused_txid = fused['prevout_hash']
        self.assertIn(fused_txid, w._cashfusion_token_tx_cache)
        del w.transactions[fused_txid]
        self.assertIsNone(token_wallet._token_fusion_tx_info(w, fused_txid))
        self.assertNotIn(fused_txid, w._cashfusion_token_tx_cache)

        # Order 2: remainder first, then fused; plus missing parent history returns False/None then resolves once present
        w2, compact2, _, fused2, rem2, _, _ = self._build_wallet_and_compact_token_fusion_tx()
        missing = dict(prevout_hash='ff' * 32, prevout_n=1, address=fused2['address'], token_data=rem2['token_data'])
        self.assertFalse(token_wallet.is_remainder(w2, missing))
        self.assertIsNone(FusionPlugin.is_fuz_coin(w2, missing))
        self.assertFalse(FusionPlugin.is_fuz_coin(w2, rem2))
        self.assertTrue(FusionPlugin.is_fuz_coin(w2, fused2))
        self.assertTrue(compact2.is_memory_compact())

        # Identity detection preserves memory-compact transactions.
        _s, _u, pub = gen_keypair()
        addr = Address.from_pubkey(pub)
        genesis_prev = '22' * 32
        cat_from_prev = bytes.fromhex(genesis_prev)[::-1]
        in0 = dict(
            address=addr, prevout_hash=genesis_prev, prevout_n=0, num_sig=1,
            signatures=['00' * 64 + '41'], type='p2pkh', x_pubkeys=[pub.hex()],
            pubkeys=[pub.hex()], sequence=0xffffffff, value=5000,
        )
        gen_full = Transaction.from_io(
            [in0], [(TYPE_ADDRESS, addr, 1000)], token_datas=[tt.fungible(cat_from_prev, 100)], sign_schnorr=True,
        )
        gen_txid = gen_full.txid()
        gen_tx = Transaction(gen_full.serialize())
        in1 = dict(in0, prevout_hash=gen_txid, prevout_n=0)
        child_full = Transaction.from_io(
            [in1], [(TYPE_ADDRESS, addr, 900)], token_datas=[None], sign_schnorr=True,
        )
        child_txid = child_full.txid()
        child_tx = Transaction(child_full.serialize())
        self.assertTrue(gen_tx.is_memory_compact() and child_tx.is_memory_compact())

        ids = tt.find_identity_outputs({gen_txid: gen_tx, child_txid: child_tx})
        self.assertIsInstance(ids, frozenset)
        self.assertEqual(ids, {(gen_txid, 0), (child_txid, 0)})
        self.assertTrue(gen_tx.is_memory_compact() and child_tx.is_memory_compact())

        # Blocked reasons and frozen NFT+FT semantics.
        a_coloc = Address.from_P2PKH_hash(hash160(b'coloc'))
        a_same = Address.from_P2PKH_hash(hash160(b'same'))
        a_nft = Address.from_P2PKH_hash(hash160(b'nft'))
        ft = tt.fungible(CATEGORY, 5 * Q)
        nft_ft = token.OutputData(id=CATEGORY, amount=10, bitfield=token.Structure.HasAmount | token.Structure.HasNFT)
        other_ft = tt.fungible(OTHER_CATEGORY, 50)

        def coin(txid, n, addr_c, td, frozen=False):
            return dict(prevout_hash=txid, prevout_n=n, address=addr_c, value=1000, height=100,
                        coinbase=False, is_frozen_coin=frozen, slp_token=None, token_data=td)

        utxos = {
            a_coloc: {'1': coin('01' * 32, 0, a_coloc, ft), '2': coin('02' * 32, 0, a_coloc, other_ft)},
            a_same: {'1': coin('03' * 32, 0, a_same, ft), '2': coin('04' * 32, 0, a_same, ft, frozen=True)},
            a_nft: {'1': coin('05' * 32, 0, a_nft, ft), '2': coin('06' * 32, 0, a_nft, nft_ft, frozen=True)},
        }
        w_blk = SimpleNamespace(
            lock=threading.RLock(), transactions={}, frozen_addresses=set(),
            storage=SimpleNamespace(get=lambda k, d=None: d), get_local_height=lambda: 200,
            get_addresses=lambda: [a_coloc, a_same, a_nft], get_addr_utxo=lambda a: utxos[a],
            is_coinbase_height_immature=lambda h, m: False,
        )
        groups = {g[0]['address']: reasons for g, reasons in token_wallet._token_groups(w_blk, CATEGORY)}
        self.assertEqual(groups[a_coloc], {'colocated'})
        self.assertEqual(groups[a_same], {'frozen_same_category'})
        self.assertEqual(groups[a_nft], set())

    def test_protobuf_parity_tor_dust_and_planning_limits(self):
        # Remote servers fail closed without Tor proxy.
        with self.assertRaisesRegex(FusionError, 'Tor proxy required'):
            token_client.fetch_server_tiers('tokenfusion.example', 8789, ssl=True, tor_host=None, tor_port=None)
        fake_fusion = SimpleNamespace(
            server_host='tokenfusion.example', server_port=8789, server_ssl=True, tor_host=None, tor_port=None,
            covert_domain_b=b'covert.tokenfusion.example',
        )
        with self.assertRaisesRegex(FusionError, 'Tor proxy required'):
            token_client.TokenFusion.open_server_connection(fake_fusion)
        with self.assertRaisesRegex(FusionError, 'Tor proxy required'):
            token_client.TokenFusion.start_covert(fake_fusion)
        fake_fusion.covert_domain_b = b'\xff\xfe'
        with self.assertRaisesRegex(FusionError, 'badly encoded covert domain'):
            token_client.TokenFusion.start_covert(fake_fusion)

        # Assert full legacy protobuf subset parity so no legacy field or message is dropped.
        def _field_sig(f):
            return (
                f.number, f.type, getattr(f, 'is_repeated', None),
                getattr(f, 'is_required', None), getattr(f, 'label', None),
                f.message_type.name if f.message_type else None,
                f.containing_oneof.name if f.containing_oneof else None,
            )

        def check_msg_parity(base_desc, tok_desc, path):
            base_fields = base_desc.fields_by_name
            tok_fields = tok_desc.fields_by_name
            self.assertTrue(set(base_fields) <= set(tok_fields), f'missing legacy fields in {path}')
            for fname, bf in base_fields.items():
                tf = tok_fields[fname]
                self.assertEqual(_field_sig(bf), _field_sig(tf), f'{path}.{fname}')
            self.assertTrue(set(base_desc.nested_types_by_name) <= set(tok_desc.nested_types_by_name),
                            f'missing nested types in {path}')
            for nname, bnested in base_desc.nested_types_by_name.items():
                check_msg_parity(bnested, tok_desc.nested_types_by_name[nname], f'{path}.{nname}')

        base_msgs = pb.DESCRIPTOR.message_types_by_name
        tok_msgs = token_pb.DESCRIPTOR.message_types_by_name
        self.assertTrue(set(base_msgs) <= set(tok_msgs))
        for name in sorted(base_msgs):
            check_msg_parity(base_msgs[name], tok_msgs[name], name)

        # Two-way cross-package wire roundtrips across core protocol phases.
        pairs = [
            (pb.ClientHello(version=b'alpha13', genesis_hash=b'\x01' * 32), token_pb.ClientHello),
            (pb.ServerHello(tiers=[10000], num_components=23, component_feerate=1000,
                            min_excess_fee=100, max_excess_fee=10000, donation_address='bitcoincash:q'), token_pb.ServerHello),
            (pb.JoinPools(tiers=[10000, 33000], tags=[pb.JoinPools.PoolTag(id=b'1234', limit=2, no_ip=True)]), token_pb.JoinPools),
            (pb.FusionBegin(tier=10000, covert_domain=b'127.0.0.1', covert_port=8788, covert_ssl=False, server_time=1700000000), token_pb.FusionBegin),
            (pb.Component(salt_commitment=b'\xaa' * 32, blank=pb.BlankComponent()), token_pb.Component),
            (pb.Error(message='wait'), token_pb.Error),
        ]
        for base_msg, tok_cls in pairs:
            raw = base_msg.SerializeToString()
            tok_msg = tok_cls()
            tok_msg.ParseFromString(raw)
            back = type(base_msg)()
            back.ParseFromString(tok_msg.SerializeToString())
            self.assertEqual(back.SerializeToString(), raw)

        p2pkh = Address.from_P2PKH_hash(hash160(b'dust-check')).to_script()
        p2sh32 = bytes([OpCodes.OP_HASH256, 32]) + bytes(32) + bytes([OpCodes.OP_EQUAL])
        min_val = tt.min_token_tier_output_value()
        for spk in (p2pkh, p2sh32):
            for amt in (1, 252, 253, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000, tt.MAX_TOKEN_AMOUNT):
                self.assertLessEqual(tt.token_dust(spk, CATEGORY, amt), min_val)

        for k in range(2, 6):
            for limit in range(2, 6):
                for total in range(k, k * limit + 1):
                    low = max(1, total - (k - 1) * limit)
                    high = min(limit, total - (k - 1))
                    running = 0
                    for v in range(low, high + 1):
                        running += tt._count_bounded_compositions(k - 1, total - v, limit)
                        self.assertEqual(tt._cum_first_part(k, total, limit, low, v), running)

        status = token_pb.TierStatusUpdate.TokenTierStatus(tier=10000, quantum=Q, players=2, min_players=6)
        with self.assertRaisesRegex(FusionError, 'duplicate CashTokenFusion pool status'):
            token_client.describe_pools([status, status], {(10000, Q)})

        # choose_bch_coins respects max_extra_dups so multi-coin buckets cannot break i - d <= C - L.
        def bch(txid, n, val, addr):
            return dict(prevout_hash=txid, prevout_n=n, value=val, address=addr)

        a_dup = Address.from_P2PKH_hash(hash160(b'dup'))
        a_single1 = Address.from_P2PKH_hash(hash160(b'single1'))
        a_single2 = Address.from_P2PKH_hash(hash160(b'single2'))
        dup_bucket = (a_dup, [bch('01' * 32, i, 40000, a_dup) for i in range(4)])  # 3 extra dups, 160k sats
        single_buckets = [
            (a_single1, [bch('02' * 32, 0, 80000, a_single1)]),
            (a_single2, [bch('03' * 32, 0, 80000, a_single2)]),
        ]
        picked = token_wallet.choose_bch_coins(
            [dup_bucket] + single_buckets, lambda _a: 0, None, max_coins=10, max_extra_dups=1,
        )
        self.assertEqual({c['address'] for c in picked}, {a_single1, a_single2})
        self.assertEqual(token_wallet.choose_bch_coins([dup_bucket], lambda _a: 0, None, max_coins=10, max_extra_dups=1), [])
        self.assertEqual(token_wallet.choose_bch_coins(single_buckets, lambda _a: 0, None, max_coins=10, max_extra_dups=-1), [])

        # plan_outputs restricts fused outputs to the affordable [min_fused, max_fused] interval
        # and rejects excess duplicate-pubkey inputs.
        tier = make_tier(quantum=Q, max_units=20, output_value=1000)
        pubs = [gen_keypair()[2] for _ in range(5)]

        # Upper-cap case: 5 distinct inputs (MIN_TX_COMPONENTS=11, MIN_PLAIN_OUTPUTS=4 -> req_plain=4 for n_fused>=2),
        # total BCH = 45,000 sats (~44,295 after input fees): affords n_fused in [2, 3] (4+ costs >= 44,420).
        coins_cap = {('10' * 32, 0): (pubs[0], 1000)}
        for i in range(1, 5):
            coins_cap[('11' * 32, i)] = (pubs[i], 11000)
        fusion_cap = SimpleNamespace(
            category=CATEGORY, component_feerate=FEERATE, num_components=24,
            min_excess_fee=0, max_excess_fee=10000, available_tiers=(200,),
            coins=coins_cap, token_amounts={('10' * 32, 0): 10 * Q}, _plan_had_feasible_tier=False,
        )
        for seed in range(20):
            plans = token_client.TokenFusion.plan_outputs(fusion_cap, tier, random.Random(seed), randbelow=lambda _: 0)
            self.assertIn(200, plans)
            self.assertLessEqual(len(plans[200].fused), 3)

        # Lower-floor case: 2 distinct inputs, 52,000 sats total (~51.7k after input fees):
        # n_fused<=4 requires >=5 plain outputs (>54.4k), so only n_fused in [5..8] is affordable.
        fusion_floor = SimpleNamespace(
            category=CATEGORY, component_feerate=FEERATE, num_components=16,
            min_excess_fee=0, max_excess_fee=10000, available_tiers=(1000,),
            coins={('12' * 32, 0): (pubs[0], 1000), ('13' * 32, 0): (pubs[1], 51000)},
            token_amounts={('12' * 32, 0): 10 * Q}, _plan_had_feasible_tier=False,
        )
        for seed in range(20):
            plans = token_client.TokenFusion.plan_outputs(fusion_floor, tier, random.Random(seed), randbelow=lambda _: 0)
            self.assertIn(1000, plans)
            self.assertGreaterEqual(len(plans[1000].fused), 5)

        # With num_components=12 and MIN_TX_COMPONENTS=11, max i - d is 1; 3 inputs on 1 pubkey has i - d = 2 -> {}.
        fusion_dup = SimpleNamespace(
            category=CATEGORY,
            component_feerate=FEERATE,
            num_components=12,
            min_excess_fee=0,
            max_excess_fee=10000,
            available_tiers=(10000,),
            coins={('20' * 32, i): (pubs[0], 1000 if i == 0 else 40000) for i in range(3)},
            token_amounts={('20' * 32, 0): 5 * Q},
            _plan_had_feasible_tier=False,
        )
        self.assertEqual(
            token_client.TokenFusion.plan_outputs(fusion_dup, tier, random.Random(1), randbelow=lambda _: 0),
            {},
        )

    def test_provenance_validation_and_cache_invalidation(self):
        # Recursive is_fuz_coin never writes spent token-only addresses to _cashfusion_address_cache,
        # and evicting a tx invalidates stale positive txid-depth cache entries.
        _sk, _uk, pub_t1 = gen_keypair()
        t1_addr = Address.from_pubkey(pub_t1)
        tok2_addr = Address.from_pubkey(gen_keypair()[2])
        _sk_f, _uk_f, pub_f = gen_keypair()
        f_addr = Address.from_pubkey(pub_f)
        opret_q = _make_fuz_opret(Q)

        def _p2pkh_in(txid, n, addr, pub, val=1000):
            return dict(
                address=addr, prevout_hash=txid, prevout_n=n, num_sig=1,
                signatures=['00' * 64 + '61'], type='p2pkh',
                x_pubkeys=[pub.hex()], pubkeys=[pub.hex()], sequence=0xffffffff, value=val,
            )

        t1_in = _p2pkh_in('33' * 32, 0, t1_addr, pub_t1)
        f_ins = [_p2pkh_in(f'{i + 0x40:02x}' * 32, i, f_addr, pub_f) for i in range(6)]
        f_outs = [(TYPE_ADDRESS, f_addr, 1000) for _ in range(11)]
        f_tds = [tt.fungible(CATEGORY, Q) for _ in range(11)]
        t1_full = Transaction.from_io(
            [t1_in] + f_ins,
            [(TYPE_SCRIPT, ScriptOutput(opret_q), 0), (TYPE_ADDRESS, t1_addr, 1000), (TYPE_ADDRESS, tok2_addr, 1000)] + f_outs,
            token_datas=[None, tt.fungible(CATEGORY, 2 * Q), tt.fungible(CATEGORY, 7)] + f_tds,
            sign_schnorr=True,
        )
        t1_id = t1_full.txid()
        t1_compact = Transaction(t1_full.serialize())
        t2_full = Transaction.from_io(
            [_p2pkh_in(t1_id, 1, t1_addr, pub_t1)] + f_ins,
            [(TYPE_SCRIPT, ScriptOutput(opret_q), 0), (TYPE_ADDRESS, tok2_addr, 1000)] + f_outs,
            token_datas=[None, tt.fungible(CATEGORY, 2 * Q)] + f_tds,
            sign_schnorr=True,
        )
        t2_id = t2_full.txid()
        t2_compact = Transaction(t2_full.serialize())
        w_chain = SimpleNamespace(
            transactions={t1_id: t1_compact, t2_id: t2_compact},
            _cashfusion_is_fuz_txid_cache={},
            _cashfusion_address_cache={},
            _cashfusion_token_tx_cache={},
            is_mine=lambda a: a == t1_addr,
            get_addresses=lambda: [t1_addr, tok2_addr],
            print_error=lambda *a: None,
        )
        coin_t2 = dict(prevout_hash=t2_id, prevout_n=1, address=tok2_addr, token_data=tt.fungible(CATEGORY, 2 * Q))
        self.assertTrue(FusionPlugin.is_fuz_coin(w_chain, coin_t2, require_depth=1))
        self.assertNotIn(t1_addr, w_chain._cashfusion_address_cache)

        # Evicting a tx from wallet.transactions clears stale positive txid cache entries.
        rem_t1 = dict(prevout_hash=t1_id, prevout_n=2, address=tok2_addr, token_data=tt.fungible(CATEGORY, 7))
        self.assertEqual(w_chain._cashfusion_is_fuz_txid_cache[t1_id], 0)
        del w_chain.transactions[t1_id]
        self.assertIsNone(FusionPlugin.is_fuz_coin(w_chain, rem_t1))
        self.assertNotIn(t1_id, w_chain._cashfusion_is_fuz_txid_cache)
        self.assertNotIn(t1_id, w_chain._cashfusion_token_tx_cache)
        self.assertEqual(FusionPlugin.get_coin_fuz_count(w_chain, rem_t1), 0)

        # is_fuz_coin never populates _cashfusion_address_cache even for fused plain BCH coins.
        w_comp, _c1, _p1, _f1, _r1, bch_f1, _pl1 = self._build_wallet_and_compact_token_fusion_tx()
        self.assertTrue(FusionPlugin.is_fuz_coin(w_comp, bch_f1))
        self.assertEqual(w_comp._cashfusion_address_cache, {})

        # Foreign FUZ\1 negative ownership cache detects equal-cardinality address-set swaps
        # and direct eviction also clears _cashfusion_is_fuz_txid_cache.
        addrs_list = [tok2_addr]
        w_foreign = SimpleNamespace(
            transactions={t1_id: t1_compact},
            _cashfusion_token_tx_cache={},
            _cashfusion_is_fuz_txid_cache={t1_id: 0},
            is_mine=lambda a: a in addrs_list,
            get_addresses=lambda: addrs_list,
        )
        self.assertIsNone(token_wallet._token_fusion_tx_info(w_foreign, t1_id))
        self.assertEqual(w_foreign._cashfusion_token_tx_cache[t1_id], ('foreign', ('set', frozenset([tok2_addr]))))
        addrs_list[:] = [t1_addr]
        self.assertIsNotNone(token_wallet._token_fusion_tx_info(w_foreign, t1_id))
        del w_foreign.transactions[t1_id]
        self.assertIsNone(token_wallet._token_fusion_tx_info(w_foreign, t1_id))
        self.assertNotIn(t1_id, w_foreign._cashfusion_is_fuz_txid_cache)

        # Positive owned cache invalidates when input ownership is lost; O(1) version avoids get_addresses.
        addrs = [Address.from_pubkey(gen_keypair()[2]) for _ in range(12)]
        get_addr_calls = [0]
        ra = list(addrs[:5])
        def _get_fast_addrs():
            get_addr_calls[0] += 1
            return ra

        w_fast = SimpleNamespace(
            lock=threading.RLock(), transactions={'aa' * 32: SimpleNamespace()},
            _recv_address_set_cached=frozenset(ra), _change_address_set_cached=frozenset(),
            _address_set_generation=0, _tx_history_generation=0,
            _cashfusion_is_fuz_txid_cache={'aa' * 32: 0}, _cashfusion_address_cache={ra[0]: 0},
            _cashfusion_token_tx_cache={'aa' * 32: None},
            get_receiving_addresses=lambda: ra, get_change_addresses=lambda: [],
            get_addresses=_get_fast_addrs,
        )
        self.assertTrue(FusionPlugin.is_fuz_coin(w_fast, {'prevout_hash': 'aa' * 32, 'prevout_n': 0, 'address': ra[0]}))
        self.assertEqual(get_addr_calls[0], 0)
        w_fast._address_set_generation += 1
        FusionPlugin._sync_fusion_caches(w_fast)
        self.assertEqual(w_fast._cashfusion_is_fuz_txid_cache, {})
        self.assertEqual(w_fast._cashfusion_address_cache, {})

        tx_own = '34' * 32
        owned_addrs = [addrs[0]]
        w_own = SimpleNamespace(
            lock=threading.RLock(),
            transactions={tx_own: SimpleNamespace(
                outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 12,
                inputs=lambda: [{'address': addrs[0], 'prevout_hash': f'{i:02x}' * 32, 'prevout_n': 1} for i in range(7)],
                token_datas=lambda: [None] + [tt.fungible(CATEGORY, Q)] * 12,
            )},
            _cashfusion_token_tx_cache={},
            _recv_address_set_cached=frozenset(owned_addrs), _change_address_set_cached=frozenset(),
            _address_set_generation=1,
            get_receiving_addresses=lambda: owned_addrs, get_change_addresses=lambda: [],
            is_mine=lambda a: a in owned_addrs,
        )
        self.assertEqual(token_wallet.TokenFusing.fusion_txids_for(w_own, [{'prevout_hash': tx_own}]), {tx_own})
        owned_addrs.clear()
        w_own._address_set_generation += 1
        self.assertEqual(token_wallet.TokenFusing.fusion_txids_for(w_own, [{'prevout_hash': tx_own}]), set())

        # Removed transactions retained raw in wallet.transactions but popped from wallet.txo are never fused.
        rm_txid = '31' * 32
        rm_tx = Transaction.from_io(
            [{'prevout_hash': 'aa' * 32, 'prevout_n': 0, 'sequence': 0xffffffff, 'scriptSig': '00'}],
            [(TYPE_SCRIPT, ScriptOutput(b'\x6a\x04FUZ\x00' + b'\x20' + b'\x11' * 32), 0), (TYPE_ADDRESS, addrs[0], 1000)],
        )
        w_rm = SimpleNamespace(transactions={rm_txid: rm_tx}, txo={}, _cashfusion_is_fuz_txid_cache={})
        self.assertFalse(FusionPlugin.is_fuz_coin(w_rm, {'prevout_hash': rm_txid, 'prevout_n': 1}))
        self.assertIsNone(token_wallet._token_fusion_tx_info(w_rm, rm_txid))

        # Structural provenance rejections: NFTs, mixed categories, bad amounts/sats, dust, scripts,
        # >1000 components, version/locktime/sequence/size violations, and min_players > n_inputs.
        opret_q1 = _make_fuz_opret(1)
        opret_q10 = _make_fuz_opret(10)
        nft_td = token.OutputData(id=CATEGORY, amount=0, bitfield=token.Structure.HasNFT)
        ins_6 = [{'address': addrs[0], 'prevout_hash': f'{i:02x}' * 32, 'prevout_n': 0, 'sequence': 0xffffffff} for i in range(6)]
        ins_7 = [{'address': addrs[0], 'prevout_hash': f'{i:02x}' * 32, 'prevout_n': 0, 'sequence': 0xffffffff} for i in range(7)]
        ins_26 = [{'address': addrs[0], 'prevout_hash': f'{i:02x}' * 32, 'prevout_n': 0, 'sequence': 0xffffffff} for i in range(26)]
        outs_12_1 = [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 12
        tds_12_1 = [None] + [tt.fungible(CATEGORY, 1)] * 12

        bad_txs = [
            # NFT-bearing
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q), 0), (TYPE_ADDRESS, addrs[0], 1000)],
                            token_datas=lambda: [None, nft_td]),
            # Mixed-category
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q), 0), (TYPE_ADDRESS, addrs[0], 1000), (TYPE_ADDRESS, addrs[1], 1000)],
                            token_datas=lambda: [None, tt.fungible(CATEGORY, Q), tt.fungible(OTHER_CATEGORY, Q)]),
            # 1 input / 1 output / 651 sats
            SimpleNamespace(inputs=lambda: ins_6[:1], outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q10), 0), (TYPE_ADDRESS, addrs[0], 651)],
                            token_datas=lambda: [None, tt.fungible(CATEGORY, 10)]),
            # Non-multiple > quantum (15 at q=10)
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q10), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 13,
                            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 10)] * 12 + [tt.fungible(CATEGORY, 15)]),
            # Mismatched fused output satoshis (1000 vs 1001)
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q10), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 11 + [(TYPE_ADDRESS, addrs[0], 1001)],
                            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 10)] * 12),
            # Multiplier >= 2^32
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: outs_12_1,
                            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 1)] * 11 + [tt.fungible(CATEGORY, 1 << 32)]),
            # Plain output below dust (<546)
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: outs_12_1 + [(TYPE_ADDRESS, addrs[1], 100)],
                            token_datas=lambda: tds_12_1 + [None]),
            # Extra non-address script output
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: outs_12_1 + [(TYPE_SCRIPT, ScriptOutput(b'\x6a\x02hi'), 1000)],
                            token_datas=lambda: tds_12_1 + [None]),
            # >1000 components (7 + 994) and min_players floor > inputs (7 + 993)
            SimpleNamespace(inputs=lambda: ins_7, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 994,
                            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 1)] * 994, version=1, locktime=0, raw='00' * 50000),
            SimpleNamespace(inputs=lambda: ins_7, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 993,
                            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 1)] * 993, version=1, locktime=0, raw='00' * 50000),
            # Version != 1, locktime != 0, non-final sequence, >100kB raw
            SimpleNamespace(inputs=lambda: ins_7, outputs=lambda: outs_12_1, token_datas=lambda: tds_12_1, version=2, locktime=0, raw='00' * 1000),
            SimpleNamespace(inputs=lambda: ins_7, outputs=lambda: outs_12_1, token_datas=lambda: tds_12_1, version=1, locktime=1, raw='00' * 1000),
            SimpleNamespace(inputs=lambda: [dict(ins_7[0], sequence=0xfffffffe)] + ins_7[1:], outputs=lambda: outs_12_1, token_datas=lambda: tds_12_1, version=1, locktime=0, raw='00' * 1000),
            SimpleNamespace(inputs=lambda: ins_7, outputs=lambda: outs_12_1, token_datas=lambda: tds_12_1, version=1, locktime=0, raw='00' * (tt.MAX_STANDARD_TX_SIZE + 1)),
            # Impossible 6-input sat conservation (12*2000=24000 out > 6*2000=12000 max in)
            SimpleNamespace(inputs=lambda: ins_6, outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addrs[0], 2000)] * 12,
                            token_datas=lambda: tds_12_1, version=1, locktime=0, raw='00' * 1500),
        ]
        for bad_tx in bad_txs:
            self.assertIsNone(token_wallet.token_fusion_quantum(bad_tx))
        # Boundary 26 + 974 = 1,000 components (25 players x 40) passes cleanly.
        tx_1000 = SimpleNamespace(
            inputs=lambda: ins_26,
            outputs=lambda: [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addrs[0], 1000)] * 974,
            token_datas=lambda: [None] + [tt.fungible(CATEGORY, 1)] * 974,
            version=1, locktime=0, raw='00' * 50000,
        )
        self.assertEqual(token_wallet.token_fusion_quantum(tx_1000), 1)
        w_nft = _HashableObj(transactions={'f1' * 32: bad_txs[0]}, txo={'f1' * 32: {addrs[0]: [(1, 1000, False)]}},
                             _cashfusion_is_fuz_txid_cache={}, is_mine=lambda a: True)
        self.assertFalse(FusionPlugin.is_fuz_coin(w_nft, {'prevout_hash': 'f1' * 32, 'prevout_n': 1, 'token_data': nft_td}))

        # Known-parent token conservation, late-parent cache eviction, P2SH20 fee recognition,
        # min_players floor, and P2PKH-only / pubkey-matching funding input checks.
        _s1, _u1, pub1 = gen_keypair()
        addr1 = Address.from_pubkey(pub1)
        parent_txs = {}
        tx_in_119 = []
        for idx_p, amt_p in enumerate((20, 20, 20, 20, 20, 19)):
            ptx = Transaction.from_io(
                [_p2pkh_in(f'{0x10 + idx_p:02x}' * 32, 0, addr1, pub1, 2000)],
                [(TYPE_ADDRESS, addr1, 1000)], token_datas=[tt.fungible(CATEGORY, amt_p)],
            )
            parent_txs[ptx.txid()] = ptx
            tx_in_119.append(_p2pkh_in(ptx.txid(), 0, addr1, pub1, 1000))
        bch_ptx = Transaction.from_io(
            [_p2pkh_in('20' * 32, 0, addr1, pub1, 200000)], [(TYPE_ADDRESS, addr1, 150000)],
        )
        parent_txs[bch_ptx.txid()] = bch_ptx
        tx_in_119.append(_p2pkh_in(bch_ptx.txid(), 0, addr1, pub1, 150000))
        tx_in_119.append(_p2pkh_in('ff' * 32, 0, addr1, pub1, 1000))  # 1 unknown parent: only 1 token left < q=10
        tx_119 = Transaction.from_io(
            tx_in_119,
            [(TYPE_SCRIPT, ScriptOutput(opret_q10), 0)] + [(TYPE_ADDRESS, addr1, 1000)] * 12 + [(TYPE_ADDRESS, addr1, 50000)],
            token_datas=[None] + [tt.fungible(CATEGORY, 10)] * 12 + [None],
        )
        # First check without one parent -> accepted, then late parent arrives -> rejected & stale cache evicted!
        tx_119_id = tx_119.txid()
        late_txs = {k: v for k, v in parent_txs.items() if k != tx_in_119[5]['prevout_hash']}
        late_txs[tx_119_id] = tx_119
        w_late = _HashableObj(
            transactions=late_txs,
            txo={tx_119_id: {addr1: [(1, 1000, False)]}},
            _cashfusion_token_tx_cache={},
            _cashfusion_is_fuz_txid_cache={tx_119_id: True},
            _recv_address_set_cached=frozenset([addr1]), _change_address_set_cached=frozenset(),
            _address_set_generation=1,
            get_receiving_addresses=lambda: [addr1], get_change_addresses=lambda: [],
            is_mine=lambda a: a == addr1,
        )
        self.assertIsNotNone(token_wallet._token_fusion_tx_info(w_late, tx_119_id))
        w_late.transactions[tx_in_119[5]['prevout_hash']] = parent_txs[tx_in_119[5]['prevout_hash']]
        self.assertIsNone(token_wallet.token_fusion_quantum(tx_119, wallet=w_late))
        self.assertIsNone(token_wallet._token_fusion_tx_info(w_late, tx_119_id))
        self.assertNotIn(tx_119_id, w_late._cashfusion_is_fuz_txid_cache)

        # Valid 8-player round with 1 P2PKH + 7 P2SH20 outputs (actual fee < naive P2PKH estimate) is accepted.
        p2sh_addr = Address.from_P2SH_hash(b'\xab' * 20)
        p_r4, in_r4 = {}, []
        for i in range(8):
            pf = Transaction.from_io([_p2pkh_in(f'{0x30 + i:02x}' * 32, 0, addr1, pub1, 2000)],
                                     [(TYPE_ADDRESS, addr1, 1000)], token_datas=[tt.fungible(CATEGORY, 20)])
            p_r4[pf.txid()] = pf
            in_r4.append(_p2pkh_in(pf.txid(), 0, addr1, pub1, 1000))
            bch_v = 75154 + (2 if i == 0 else 0)
            pbtx = Transaction.from_io([_p2pkh_in(f'{0x40 + i:02x}' * 32, 0, addr1, pub1, bch_v + 500)],
                                       [(TYPE_ADDRESS, addr1, bch_v)])
            p_r4[pbtx.txid()] = pbtx
            in_r4.append(_p2pkh_in(pbtx.txid(), 0, addr1, pub1, bch_v))
        tx_p2sh_ok = Transaction.from_io(
            in_r4,
            [(TYPE_SCRIPT, ScriptOutput(opret_q10), 0)] + [(TYPE_ADDRESS, addr1, 1000)] * 2
            + [(TYPE_ADDRESS, addr1, 10500)] * 7 + [(TYPE_ADDRESS, p2sh_addr, 1000)] * 14
            + [(TYPE_ADDRESS, p2sh_addr, 10500)] * 49,
            token_datas=[None] + [tt.fungible(CATEGORY, 10)] * 2 + [None] * 7 + [tt.fungible(CATEGORY, 10)] * 14 + [None] * 49,
        )
        self.assertEqual(token_wallet.token_fusion_quantum(tx_p2sh_ok, wallet=SimpleNamespace(transactions=p_r4)), 10)

        # min_players floor (7 inputs + 274 outputs -> 8 players > 7 inputs) and P2SH20 / mismatched-pubkey funding inputs rejected.
        ptxs_f, ins_f = {}, []
        for i in range(6):
            pf = Transaction.from_io([_p2pkh_in(f'{0x50 + i:02x}' * 32, 0, addr1, pub1, 2000)],
                                     [(TYPE_ADDRESS, addr1, 1000)], token_datas=[tt.fungible(CATEGORY, 2)])
            ptxs_f[pf.txid()] = pf
            ins_f.append(_p2pkh_in(pf.txid(), 0, addr1, pub1, 1000))
        pb_big = Transaction.from_io([_p2pkh_in('60' * 32, 0, addr1, pub1, 2_710_000)], [(TYPE_ADDRESS, addr1, 2_700_000)])
        ptxs_f[pb_big.txid()] = pb_big
        ins_f.append(_p2pkh_in(pb_big.txid(), 0, addr1, pub1, 2_700_000))
        tx_minp = Transaction.from_io(
            ins_f,
            [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addr1, 1000)] * 12 + [(TYPE_ADDRESS, addr1, 10000)] * 262,
            token_datas=[None] + [tt.fungible(CATEGORY, 1)] * 12 + [None] * 262,
        )
        self.assertIsNone(token_wallet.token_fusion_quantum(tx_minp, wallet=SimpleNamespace(transactions=ptxs_f)))

        pb_p2sh = Transaction.from_io([_p2pkh_in('61' * 32, 0, addr1, pub1, 80000)], [(TYPE_ADDRESS, p2sh_addr, 76000)])
        ptxs_p2sh = dict(ptxs_f, **{pb_p2sh.txid(): pb_p2sh})
        outs_ok = [(TYPE_SCRIPT, ScriptOutput(opret_q1), 0)] + [(TYPE_ADDRESS, addr1, 1000)] * 12 + [(TYPE_ADDRESS, addr1, 10000)] * 6
        tds_ok = [None] + [tt.fungible(CATEGORY, 1)] * 12 + [None] * 6
        tx_p2sh_in = Transaction.from_io(
            ins_f[:6] + [dict(_p2pkh_in(pb_p2sh.txid(), 0, p2sh_addr, pub1, 76000), type='p2sh')], outs_ok, token_datas=tds_ok,
        )
        self.assertIsNone(token_wallet.token_fusion_quantum(tx_p2sh_in, wallet=SimpleNamespace(transactions=ptxs_p2sh)))
        tx_unk_p2sh = SimpleNamespace(
            inputs=lambda: ins_f[:6] + [{'prevout_hash': pb_p2sh.txid(), 'prevout_n': 0, 'value': 76000, 'type': 'unknown', 'sequence': 0xffffffff}],
            outputs=lambda: outs_ok, token_datas=lambda: tds_ok, version=1, locktime=0, raw='00' * 1000,
        )
        self.assertIsNone(token_wallet.token_fusion_quantum(tx_unk_p2sh, wallet=SimpleNamespace(transactions=ptxs_p2sh)))
        pub_other = gen_keypair()[2]
        tx_badpk = Transaction.from_io(ins_f[:6] + [_p2pkh_in(pb_big.txid(), 0, addr1, pub_other, 2_700_000)], outs_ok, token_datas=tds_ok)
        self.assertIsNone(token_wallet.token_fusion_quantum(tx_badpk, wallet=SimpleNamespace(transactions=ptxs_f)))
        tx_good = Transaction.from_io(ins_f, outs_ok, token_datas=tds_ok)
        self.assertEqual(token_wallet.token_fusion_quantum(tx_good, wallet=SimpleNamespace(transactions=ptxs_f)), 1)

        # identity_outpoints() refreshes cached hist_gen even when transaction keys are unchanged.
        w_id = _HashableObj(lock=threading.RLock(), _tx_history_generation=10,
                            transactions={'11' * 32: SimpleNamespace(inputs=lambda: [], outputs=lambda: [], token_datas=lambda: [])})
        token_wallet.identity_outpoints(w_id)
        self.assertEqual(w_id._token_identities[0], 10)
        w_id._tx_history_generation = 11
        token_wallet.identity_outpoints(w_id)
        self.assertEqual(w_id._token_identities[0], 11)

    def test_planning_feasibility_and_fee_bounds(self):
        from .. import fusion as fusion_mod
        pubs = [gen_keypair()[2] for _ in range(6)]
        addrs = [Address.from_pubkey(p) for p in pubs]
        hex_c = token_wallet.category_hex(CATEGORY)

        # bch_needed(d) matches BCH_AT_LEAST=80,000 across 1..7 distinct addresses.
        self.assertEqual(token_wallet.BCH_AT_LEAST, 80000)
        self.assertEqual([token_wallet.bch_needed(d) for d in range(1, 8)],
                         [150000, 130000, 110000, 90000, 80000, 80000, 80000])

        # Unlucky random fuzz_fee draw on structurally affordable budget still marks _plan_had_feasible_tier.
        tier = make_tier(quantum=Q, max_units=20, output_value=1000)
        coins_tight = {('30' * 32, 0): (pubs[0], 1000), **{('31' * 32, i): (pubs[i], 11000) for i in range(1, 5)}}
        fusion_fuzz = SimpleNamespace(
            category=CATEGORY, component_feerate=FEERATE, num_components=24,
            min_excess_fee=0, max_excess_fee=10000, available_tiers=(10000,),
            coins=coins_tight, token_amounts={('30' * 32, 0): 10 * Q}, _plan_had_feasible_tier=False,
        )
        self.assertEqual(token_client.TokenFusion.plan_outputs(fusion_fuzz, tier, random.Random(0), randbelow=lambda m: m - 1), {})
        self.assertTrue(fusion_fuzz._plan_had_feasible_tier)

        # CompactSize boundary exact-cost fallback & _min_fee_token_split exact feerate optimization.
        self.assertEqual(sorted(token_client._min_fee_token_split(508, 2, 1, 400)), [252, 256])
        self.assertEqual(token_client._min_fee_token_split(2, 2, 200, 20, maximize=True), [200, 200])
        sum_tok_fee = lambda parts, rate: sum(token_client.token_output_fee(CATEGORY, p, rate) for p in parts)
        self.assertEqual(sum_tok_fee(token_client._min_fee_token_split(65788, 2, 1, 65536, maximize=False, feerate=1250), 1250), 178)
        self.assertEqual(sum_tok_fee(token_client._min_fee_token_split(65788, 2, 1, 65536, maximize=True, feerate=1250), 1250), 179)
        self.assertEqual(sum_tok_fee(token_client._min_fee_token_split(65788, 2, 1, 65536, maximize=False, feerate=1246), 1246), 177)
        self.assertEqual(sum_tok_fee(token_client._min_fee_token_split(65788, 2, 1, 65536, maximize=True, feerate=1246), 1246), 178)

        tier_cs = make_tier(quantum=2**31, max_units=2, output_value=1000)
        coins_cs = {('50' * 32, 0): (pubs[0], 1000),
                    **{('51' * 32, i): (pubs[i], 10000 if i < 4 else 11994) for i in range(1, 5)}}
        fusion_cs = SimpleNamespace(
            category=CATEGORY, component_feerate=FEERATE, num_components=24,
            min_excess_fee=0, max_excess_fee=10000, available_tiers=(1,),
            coins=coins_cs, token_amounts={('50' * 32, 0): 2**32}, _plan_had_feasible_tier=False,
        )
        plans_cs = token_client.TokenFusion.plan_outputs(fusion_cs, tier_cs, random.Random(3), randbelow=lambda _: 0)
        self.assertEqual(plans_cs[1].fused, (2**31, 2**31))

        # Exact-cost balanced fallback when conservative max-width bound is unaffordable, and zero-fuzz rejection.
        tier_r20 = make_tier(quantum=100, max_units=3, output_value=1000)
        fr20 = 10000
        off20 = token_client.Protocol.MIN_OUTPUT + token_client.component_fee(34, fr20)
        in_f20 = sum(token_client.component_fee(token_client.size_of_input(p), fr20) for p in pubs[:5])
        ex_tok20 = 2 * (tier_r20.output_value + token_client.token_output_fee(CATEGORY, 200, fr20))
        target20 = in_f20 + 4 * off20 + ex_tok20 + 15
        coins_r20 = {('60' * 32, 0): (pubs[0], 1000),
                     **{('61' * 32, i): (pubs[i], 10000 if i < 4 else (target20 - 1000 - 30000)) for i in range(1, 5)}}
        fusion_r20 = SimpleNamespace(
            category=CATEGORY, component_feerate=fr20, num_components=24,
            min_excess_fee=0, max_excess_fee=10000, available_tiers=(1,),
            coins=coins_r20, token_amounts={('60' * 32, 0): 400}, _plan_had_feasible_tier=False,
        )
        self.assertEqual(token_client.TokenFusion.plan_outputs(fusion_r20, tier_r20, random.Random(1), randbelow=lambda _: 0)[1].fused, (200, 200))
        fusion_nofuzz = SimpleNamespace(**{**fusion_r20.__dict__, 'component_feerate': 1000, 'min_excess_fee': 12, 'max_excess_fee': 12, 'available_tiers': (10000,)})
        self.assertEqual(token_client.TokenFusion.plan_outputs(fusion_nofuzz, tier_r20, random.Random(1)), {})

        # plannable_token_tiers & allocate_outputs filter out fee-ineligible tiers before selecting quanta.
        t_bad = make_tier(quantum=10000, max_units=20, output_value=40000)
        t_ok = make_tier(quantum=1000, max_units=20, output_value=1000)
        self.assertEqual(list(token_client.plannable_token_tiers({10000: t_bad, 1000: t_ok}, 12, 10000)), [1000])
        tf_alloc = object.__new__(token_client.TokenFusion)
        tf_alloc.category = CATEGORY
        tf_alloc.coins = {('91' * 32, 0): (pubs[0], 1000), ('92' * 32, 0): (pubs[1], 250000)}
        tf_alloc.token_amounts = {('91' * 32, 0): 10000}
        tf_alloc.token_tiers = {10000: t_bad, 1000: t_ok}
        tf_alloc.component_feerate = 1000
        tf_alloc.min_excess_fee = 12
        tf_alloc.max_excess_fee = 10000
        tf_alloc.num_components = 23
        tf_alloc.available_tiers = [10000, 18000, 33000, 56000, 100000]
        tf_alloc.max_outputs = None
        tf_alloc.on_no_plan = None
        tf_alloc.print_error = lambda *a, **kw: None
        tf_alloc.allocate_outputs()
        self.assertIn(1000, tf_alloc.token_tier_quanta)
        self.assertTrue(tf_alloc.plans)

        # Stochastic draw failure never poisons nothing_fits, and chooser preplans reuse without re-rolling.
        tok_p = {'prevout_hash': '11' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[0], 'token_data': tt.fungible(CATEGORY, Q)}
        bch_p = {'prevout_hash': '22' * 32, 'prevout_n': 0, 'value': 150000, 'height': 100, 'address': addrs[1], 'token_data': None}
        w_p = _make_stub_wallet(addrs[:2], utxos={addrs[0]: {'11'*32+':0': tok_p}, addrs[1]: {'22'*32+':0': bch_p}}, pub=pubs[0])
        tf_p = _make_stub_tf(unfused=[tok_p], buckets=[(addrs[1], [bch_p])])
        f_stoch = SimpleNamespace(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
                                  available_tiers=(33000,), _tiers_ver_at_greet=0, add_coins_from_wallet=lambda w, pw, cs: None)
        orig_ro = token_client.random_outputs_for_tier
        token_client.random_outputs_for_tier = lambda *a, **kw: []
        try:
            with self.assertRaisesRegex(FusionError, 'No outputs available'):
                tf_p.chooser(w_p, None, CATEGORY)(f_stoch, {Q: tier})
            self.assertIsNone(tf_p.nothing_fits_reason(w_p, hex_c, token_wallet.outpoints([tok_p]), bch_ops=token_wallet.outpoints([bch_p])))
        finally:
            token_client.random_outputs_for_tier = orig_ro

        tf_sess = object.__new__(token_client.TokenFusion)
        tf_sess.category = CATEGORY
        tf_sess.status = ('connecting', '')
        tf_sess.num_components = 23
        tf_sess.component_feerate = 1000
        tf_sess.min_excess_fee = 12
        tf_sess.max_excess_fee = 300000
        tf_sess.available_tiers = (5000,)
        tf_sess.token_tiers = {Q: tier}
        tf_sess.coins = {}
        tf_sess.token_amounts = {}
        tf_sess.on_no_plan = None
        tf_sess._tiers_ver_at_greet = 0
        tf_sess.print_error = lambda *a, **kw: None
        def _add_p(w, pw, cs):
            for c in cs:
                op = (c['prevout_hash'], c['prevout_n'])
                tf_sess.coins[op] = (pubs[0], c['value'])
                if c.get('token_data') is not None:
                    tf_sess.token_amounts[op] = c['token_data'].amount
        tf_sess.add_coins_from_wallet = _add_p
        tf_p.chooser(w_p, None, CATEGORY)(tf_sess, {Q: tier})
        self.assertIsNotNone(tf_sess._preplanned_allocation)
        token_client.random_outputs_for_tier = _raiser(AssertionError('must reuse preplan'))
        try:
            tf_sess.allocate_outputs()
        finally:
            token_client.random_outputs_for_tier = orig_ro
        self.assertTrue(bool(tf_sess.plans))

        # Deterministically unabsorbable excess BCH -> feasible=False and chooser caches 'no_plan';
        # multi-output split excludes unabsorbable 5-output split while accepting feasible 2-output split.
        tier_q1 = make_tier(quantum=1)
        plans_10m, feas_10m = token_client.plan_token_tier_outputs(
            CATEGORY, {('f0' * 32, 0): (pubs[0], 1000), ('f1' * 32, 0): (pubs[0], 10_000_000)},
            {('f0' * 32, 0): 1}, tier_q1, available_tiers=(10_000,), num_components=23,
            component_feerate=1000, min_excess_fee=12, max_excess_fee=300_000, rng=random.Random(1),
        )
        self.assertEqual((plans_10m, feas_10m), ({}, False))

        coins_5u = {('03' * 32, 0): (pubs[0], 1000), ('04' * 32, 0): (pubs[1], 185000)}
        for seed in range(10):
            pl5, f5 = token_client.plan_token_tier_outputs(
                CATEGORY, coins_5u, {('03' * 32, 0): 5}, tier_q1, available_tiers=(10,),
                num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300_000, rng=random.Random(seed),
            )
            self.assertTrue(f5)
            self.assertLess(len(pl5[10].fused), 5)

        # Exact 53-bit exponential endpoint and foreign aggregate MAX_TOKEN_AMOUNT supply feasibility.
        self.assertEqual(fusion_mod.max_random_output_draw(1), 37)
        self.assertFalse(token_client.is_token_coins_structurally_feasible(
            CATEGORY, {('d0' * 32, 0): (pubs[0], 1000), ('d1' * 32, 0): (pubs[0], 152_629)},
            {('d0' * 32, 0): 1}, {1: tier_q1}, available_tiers=(1,), num_components=17,
            component_feerate=1000, min_excess_fee=12, max_excess_fee=300_000,
        ))
        self.assertTrue(token_client.is_token_coins_structurally_feasible(
            CATEGORY, {('d0' * 32, 0): (pubs[0], 1000), ('d1' * 32, 0): (pubs[0], 152_627)},
            {('d0' * 32, 0): 1}, {1: tier_q1}, available_tiers=(1,), num_components=17,
            component_feerate=1000, min_excess_fee=12, max_excess_fee=300_000,
        ))
        q_big = tt.MAX_TOKEN_AMOUNT // 16
        t_sup_bad = make_tier(quantum=q_big, max_units=8, min_fused_outputs=16)
        t_sup_ok = make_tier(quantum=q_big, max_units=8, min_fused_outputs=13)
        coins_sup = {('01' * 32, 0): (pubs[0], 1000), ('02' * 32, 0): (pubs[0], 150000)}
        self.assertFalse(token_client.is_token_coins_structurally_feasible(
            CATEGORY, coins_sup, {('01' * 32, 0): 8 * q_big}, {q_big: t_sup_bad},
            available_tiers=(10000,), num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
        ))
        self.assertTrue(token_client.is_token_coins_structurally_feasible(
            CATEGORY, coins_sup, {('01' * 32, 0): 8 * q_big}, {q_big: t_sup_ok},
            available_tiers=(10000,), num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
        ))

    def test_bch_selection_and_funding_diagnostics(self):
        from .. import comms
        addrs = [Address.from_P2PKH_hash(hash160(f'sel-{i}'.encode())) for i in range(65)]
        pub = gen_keypair()[2]
        hex_c = token_wallet.category_hex(CATEGORY)
        tier = make_tier(quantum=Q)
        tier_q1 = make_tier(quantum=1)

        # Subset DP finds 6-coin combination when greedy fails.
        h2 = token_wallet.bch_needed(2)
        def _mk_b(tag, n, total):
            a = Address.from_P2PKH_hash(hash160(tag))
            return a, [dict(prevout_hash=hashlib.sha256(tag).hexdigest(), prevout_n=i, value=total // n, address=a) for i in range(n)]
        picked_dp = token_wallet.choose_bch_coins(
            [_mk_b(b'A', 3, int(0.40 * h2)), _mk_b(b'B', 3, int(0.40 * h2)),
             _mk_b(b'C', 2, int(0.35 * h2)), _mk_b(b'D', 2, int(0.35 * h2)), _mk_b(b'E', 2, int(0.35 * h2))],
            lambda _a: 0, None, max_coins=7,
        )
        self.assertTrue(picked_dp and len(picked_dp) <= 7 and sum(c['value'] for c in picked_dp) >= token_wallet.bch_needed(3))

        # Sibling & avoid_txids avoidance, conflict-free DFS search, and large-bucket preference over siblings.
        tx_same, tx_indep, tx_tok = 'ab' * 32, 'cd' * 32, 'b1' * 32
        picked_sib = token_wallet.choose_bch_coins([
            (addrs[0], [{'prevout_hash': tx_same, 'prevout_n': 0, 'value': 160000}]),
            (addrs[1], [{'prevout_hash': tx_same, 'prevout_n': 1, 'value': 160000}]),
            (addrs[2], [{'prevout_hash': tx_indep, 'prevout_n': 0, 'value': 160000}]),
        ], lambda _a: 1, None)
        self.assertEqual({c['prevout_hash'] for c in picked_sib}, {tx_same, tx_indep})

        # Unlinked buckets beat avoid_txids across greedy orders & seeds.
        buckets_avoid = [
            (addrs[0], [{'prevout_hash': 'b2' * 32, 'prevout_n': j, 'value': 10000} for j in range(3)]),
            (addrs[1], [{'prevout_hash': 'b3' * 32, 'prevout_n': j, 'value': 10000} for j in range(3)]),
            (addrs[2], [{'prevout_hash': 'b4' * 32, 'prevout_n': j, 'value': 70000} for j in range(2)]),
            (addrs[3], [{'prevout_hash': tx_tok, 'prevout_n': 0, 'value': 60000}]),
        ]
        for seed in range(6):
            p_av = token_wallet.choose_bch_coins(buckets_avoid, lambda _a: 1, random.Random(seed), max_coins=7, avoid_txids={tx_tok})
            self.assertTrue(p_av and tx_tok not in {c['prevout_hash'] for c in p_av})

        # Conflict-free subset search avoids consolidating same-tx siblings ({T,C}+{B,J}=149k).
        r_cf = [
            (addrs[0], [{'prevout_hash': 'T', 'value': 40000}, {'prevout_hash': 'B', 'value': 40000}]),
            (addrs[1], [{'prevout_hash': 'T', 'value': 40000}, {'prevout_hash': 'C', 'value': 39000}]),
            (addrs[2], [{'prevout_hash': 'T', 'value': 40000}, {'prevout_hash': 'D', 'value': 38000}]),
            (addrs[3], [{'prevout_hash': 'B', 'value': 35000}, {'prevout_hash': 'J', 'value': 35000}]),
        ]
        p_cf = token_wallet.choose_bch_coins(r_cf, lambda _a: 0, None, max_coins=7)
        self.assertEqual((len(p_cf), sum(c['value'] for c in p_cf), {c['prevout_hash'] for c in p_cf}), (4, 149000, {'T', 'C', 'B', 'J'}))

        # Independent large bucket (410k) beats consolidating ordinary BCH siblings (70k+70k).
        b_sibs = [
            (addrs[1], [{'prevout_hash': 'f1' * 32, 'prevout_n': 0, 'value': 70000, 'address': addrs[1]}]),
            (addrs[2], [{'prevout_hash': 'f1' * 32, 'prevout_n': 1, 'value': 70000, 'address': addrs[2]}]),
            (addrs[3], [{'prevout_hash': 'f2' * 32, 'prevout_n': 0, 'value': 410000, 'address': addrs[3]}]),
        ]
        for av in ((), {'f0' * 32}):
            self.assertEqual([c['value'] for c in token_wallet.choose_bch_coins(b_sibs, lambda a: 1, random.Random(1), avoid_txids=av, strict_avoid=bool(av))], [410000])

        # Exhausted ordinary conflict-free search falls back to safe very_large bucket or reports 'inconclusive'.
        b_fam_a = [(f'a{i}', [{'prevout_hash': 'aa' * 32, 'prevout_n': i, 'value': 20000},
                              {'prevout_hash': f'{0x1000 + i:064x}', 'prevout_n': 0, 'value': 20000}]) for i in range(225)]
        b_fam_b = [(f'b{i}', [{'prevout_hash': 'bb' * 32, 'prevout_n': i, 'value': 20000},
                              {'prevout_hash': f'{0x2000 + i:064x}', 'prevout_n': 0, 'value': 20000}]) for i in range(225)]
        big_401k = ('big', [{'prevout_hash': 'cc' * 32, 'prevout_n': 0, 'value': 401000}])
        self.assertEqual([c['value'] for c in token_wallet.choose_bch_coins(b_fam_a + b_fam_b + [big_401k], lambda _a: 0, None, max_coins=7)], [401000])
        exh_flag = []
        self.assertEqual(token_wallet.choose_bch_coins(b_fam_a + b_fam_b, lambda _a: 0, None, max_coins=7, exhausted_out=exh_flag), [])
        self.assertTrue(exh_flag)
        tok_exh = {'prevout_hash': 'd0' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[0], 'token_data': tt.fungible(CATEGORY, Q)}
        self.assertEqual(_make_stub_tf().bch_funding_status(_make_stub_wallet(addrs[:1]), [tok_exh], buckets=b_fam_a + b_fam_b), (False, 0, 'inconclusive'))

        # Shorter sufficient prefix fallback, deferred seed-sibling fallback, and drop-one independent priority.
        bch_150a = {'prevout_hash': '23' * 32, 'prevout_n': 0, 'value': 150000, 'height': 100, 'address': addrs[2], 'token_data': None}
        bch_150b = {'prevout_hash': '24' * 32, 'prevout_n': 0, 'value': 150000, 'height': 100, 'address': addrs[3], 'token_data': None}
        w_pref = _make_stub_wallet([addrs[0], addrs[2], addrs[3]], utxos={addrs[0]: {'d0'*32+':0': tok_exh}}, pub=pub)
        tf_pref = _make_stub_tf(unfused=[tok_exh], buckets=[(addrs[2], [bch_150a]), (addrs[3], [bch_150b])])
        picked_pref = []
        tf_pref.chooser(w_pref, None, CATEGORY)(
            SimpleNamespace(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
                            available_tiers=(1,), _tiers_ver_at_greet=0, add_coins_from_wallet=lambda w, pw, cs: picked_pref.extend(cs)),
            {Q: tier},
        )
        self.assertEqual(len(picked_pref), 2)

        # Deferred seed-sibling single succeeds when independent 3-coin buckets leave too few plain slots.
        tok_sib = {'prevout_hash': 'a0' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[0], 'token_data': tt.fungible(CATEGORY, 1)}
        coloc_sib = {'prevout_hash': 'b0' * 32, 'prevout_n': 0, 'value': 50000, 'height': 100, 'address': addrs[0], 'token_data': None, 'is_frozen_coin': False}
        ext_sib = {'prevout_hash': 'b0' * 32, 'prevout_n': 1, 'value': 100000, 'height': 100, 'address': addrs[1], 'token_data': None, 'is_frozen_coin': False}
        indep_3c = [(addrs[2 + bi], [{'prevout_hash': f'{0xc0 + bi * 3 + ci:02x}' * 32, 'prevout_n': 0,
                                      'value': 31668 if ci == 0 else 31666, 'height': 100, 'address': addrs[2 + bi],
                                      'token_data': None, 'is_frozen_coin': False} for ci in range(3)]) for bi in range(3)]
        w_sib = _make_stub_wallet(addrs[:5], utxos={addrs[0]: {'t': tok_sib, 'b': coloc_sib}}, pub=pub)
        self.assertEqual(
            _make_stub_tf().bch_funding_status(w_sib, [tok_sib], buckets=[(addrs[1], [ext_sib])] + indep_3c,
                                               token_tiers={1: tier_q1}, max_components=17, server_params=((400,), 1000, 12, 300_000)),
            (True, 0, ''),
        )

        # Drop-one retries stay on independent buckets before allowing seed sibling S.
        seed_d1 = {'prevout_hash': 'b0' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[0], 'token_data': None, 'is_frozen_coin': False}
        ext_d1 = [
            (addrs[1], [{'prevout_hash': 'c1' * 32, 'prevout_n': 0, 'value': 50000, 'height': 100, 'address': addrs[1], 'token_data': None}]),
            (addrs[2], [{'prevout_hash': 'c2' * 32, 'prevout_n': 0, 'value': 29000, 'height': 100, 'address': addrs[2], 'token_data': None}]),
            (addrs[3], [{'prevout_hash': 'c3' * 32, 'prevout_n': 0, 'value': 28000, 'height': 100, 'address': addrs[3], 'token_data': None}]),
            (addrs[4], [{'prevout_hash': 'c4' * 32, 'prevout_n': 0, 'value': 20000, 'height': 100, 'address': addrs[4], 'token_data': None}]),
            (addrs[5], [{'prevout_hash': 'b0' * 32, 'prevout_n': 1, 'value': 11000, 'height': 100, 'address': addrs[5], 'token_data': None}]),
            (addrs[6], [{'prevout_hash': 'c6' * 32, 'prevout_n': 0, 'value': 3000, 'height': 100, 'address': addrs[6], 'token_data': None}]),
        ]
        picked_d1, _, _ = _make_stub_tf()._search_funded_bch_plan(
            w_sib, [tok_sib], [seed_d1], 7, None, ext_d1, set(), set(),
            lambda ub, exh: token_wallet.choose_bch_coins(ub, lambda _c: False, random.Random(1), max_coins=7, seed_coins=[seed_d1], exhausted_out=exh),
            lambda bch_cs: token_client.is_token_coins_structurally_feasible(
                CATEGORY, {(tok_sib['prevout_hash'], 0): (pub, 1000), **{(c['prevout_hash'], c['prevout_n']): (pub, c['value']) for c in bch_cs}},
                {(tok_sib['prevout_hash'], 0): 1}, {1: tier_q1}, available_tiers=(30,), num_components=17,
                component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
            ),
            {},
        )
        self.assertEqual(sorted(c['value'] for c in picked_d1 if c['address'] != addrs[0]), [3000, 20000, 28000, 50000])
        self.assertNotIn(addrs[5], {c['address'] for c in picked_d1})

        # 2-group joint funding, per-coin-count & quantum-compatible retention (>40 groups), and chooser fallback.
        h1 = token_wallet.bch_needed(1)
        half = int(0.6 * h1)
        tok_j1 = dict(prevout_hash='41' * 32, prevout_n=0, address=addrs[0], value=1000, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=tt.fungible(CATEGORY, 5 * Q))
        tok_j2 = dict(prevout_hash='42' * 32, prevout_n=0, address=addrs[1], value=1000, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=tt.fungible(CATEGORY, 5 * Q))
        bch_j1 = dict(prevout_hash='43' * 32, prevout_n=0, address=addrs[0], value=half, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=None)
        bch_j2 = dict(prevout_hash='44' * 32, prevout_n=0, address=addrs[1], value=half, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=None)
        w_joint = _make_stub_wallet(addrs[:2], utxos={addrs[0]: {'t': tok_j1, 'b': bch_j1}, addrs[1]: {'t': tok_j2, 'b': bch_j2}}, pub=pub, fuse_depth=1)
        self.assertEqual(_make_stub_tf().bch_funding_status(w_joint, [tok_j1, tok_j2], buckets=[]), (True, 0, ''))

        # Unplannable 500-BCH pair falls back to plannable singleton B.
        bch_huge = dict(bch_j1, value=50_000_000_000)
        bch_200k = dict(bch_j2, value=200_000)
        w_fb = _make_stub_wallet(addrs[:2], utxos={addrs[0]: {'t': tok_j1, 'b': bch_huge}, addrs[1]: {'t': tok_j2, 'b': bch_200k}}, pub=pub, fuse_depth=1)
        tf_fb = _make_stub_tf(unfused=[tok_j1, tok_j2], buckets=[])
        added_fb = []
        tf_fb.chooser(w_fb, None, CATEGORY)(
            SimpleNamespace(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
                            available_tiers=token_server.TOKEN_BCH_TIERS, add_coins_from_wallet=lambda w, pw, cs: added_fb.extend(cs)),
            {Q: tier},
        )
        self.assertEqual({c['prevout_hash'] for c in added_fb}, {'42' * 32, '44' * 32})

        # >40 groups: quantum-compatible pair preserved, impossible 4+4 co-located BCH reports need_bch (not inconclusive),
        # and pruned unplannable zero-seed groups never poison nothing_fits.
        groups_45 = [
            [{'address': addrs[0], 'prevout_hash': '01' * 32, 'token_data': tt.fungible(CATEGORY, 74)}],
            [{'address': addrs[1], 'prevout_hash': '02' * 32, 'token_data': tt.fungible(CATEGORY, 38)}],
            [{'address': addrs[2], 'prevout_hash': '03' * 32, 'token_data': tt.fungible(CATEGORY, 37)}],
        ] + [[{'address': addrs[i], 'prevout_hash': f'{i:02x}' * 32, 'token_data': tt.fungible(CATEGORY, 74)}] for i in range(3, 45)]
        coloc_45 = {addrs[0]: [{'value': 78000}], addrs[1]: [{'value': 77000}], addrs[2]: [{'value': 75000}],
                    **{addrs[i]: [{'value': 77500}] for i in range(3, 45)}}
        cands_45, _ = token_wallet._two_group_candidates(groups_45, coloc_45, set(), set(), token_tiers={1: tier_q1})
        self.assertTrue({addrs[1], addrs[2]}.issubset({g[0]['address'] for g in cands_45}))

        utxos_41, unf_41 = {}, []
        for idx in range(41):
            a = addrs[idx]
            tc = dict(prevout_hash=f'{idx + 1:02x}' * 32, prevout_n=0, address=a, value=1000, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=tt.fungible(CATEGORY, Q))
            unf_41.append(tc)
            utxos_41[a] = {'t': tc, **{f'b{j}': dict(prevout_hash=f'{idx + 100:02x}' * 32, prevout_n=j, address=a, value=20000, height=10, coinbase=False, is_frozen_coin=False, slp_token=None, token_data=None) for j in range(4)}}
        w_41 = _make_stub_wallet(addrs[:41], utxos=utxos_41, pub=pub, fuse_depth=1)
        self.assertEqual(_make_stub_tf().bch_funding_status(w_41, unf_41, buckets=[], token_tiers={Q: tier}), (False, 0, 'need_bch'))

        # Funding diagnostic taxonomy: colocated_depth, no_plan vs inconclusive, too_many_token_coins,
        # no_quantum, dusted vs need_bch, and min_depth ignoring tier-ineligible addresses.
        tf_d = _make_stub_tf(depth_fn=lambda w, c, t: 1, at_depth_fn=lambda w, cs, d: all(c is bch_150a for c in cs))
        w_cd = _make_stub_wallet([addrs[0], addrs[2]], utxos={addrs[0]: {'b': bch_j1}}, pub=pub, fuse_depth=2)
        self.assertEqual(tf_d.bch_funding_status(w_cd, [tok_j1], buckets=[(addrs[2], [bch_150a])], token_tiers={Q: tier}),
                         (False, 1, 'colocated_depth'))

        bch_9m = [(addrs[1], [{'prevout_hash': 'e1' * 32, 'prevout_n': 0, 'value': 9_000_000, 'height': 100, 'address': addrs[1], 'token_data': None}])]
        bch_9x9m = [(addrs[1 + i], [{'prevout_hash': f'{0xe1 + i:02x}' * 32, 'prevout_n': 0, 'value': 9_000_000, 'height': 100, 'address': addrs[1 + i], 'token_data': None}]) for i in range(9)]
        srv_p = ((10_000,), 1000, 12, 300_000)
        self.assertEqual(_make_stub_tf().bch_funding_status(w_pref, [tok_exh], buckets=bch_9m, token_tiers={Q: tier}, max_components=23, server_params=srv_p),
                         (False, 0, 'no_plan'))
        self.assertEqual(_make_stub_tf().bch_funding_status(w_pref, [tok_exh], buckets=bch_9x9m, token_tiers={Q: tier}, max_components=23, server_params=srv_p),
                         (False, 0, 'inconclusive'))

        toks_3 = [{'prevout_hash': f'{0xc1 + i:02x}' * 32, 'prevout_n': i, 'value': 1000, 'height': 100, 'address': addrs[0], 'token_data': tt.fungible(CATEGORY, Q)} for i in range(3)]
        bch_ok = [(addrs[1], [{'prevout_hash': 'c9' * 32, 'prevout_n': 0, 'value': 200000, 'height': 100, 'address': addrs[1], 'token_data': None}])]
        tf_3 = _make_stub_tf(unfused=toks_3, buckets=bch_ok)
        self.assertEqual(tf_3.bch_funding_status(w_pref, toks_3, buckets=bch_ok, token_tiers={Q: tier}), (False, 0, 'too_many_token_coins'))
        with self.assertRaisesRegex(FusionError, 'too many fungible token coins'):
            tf_3.chooser(w_pref, None, CATEGORY)(SimpleNamespace(num_components=23, _tiers_ver_at_greet=0), {Q: tier})
        self.assertEqual(tf_3.nothing_fits_reason(w_pref, hex_c, token_wallet.outpoints(toks_3)), 'too_many_token_coins')

        # Tier-ineligible dusted address (500 < Q=1000 with 8 co-located BCH) records 'no_quantum',
        # while eligible dusted address (10 >= q=10 with 8 co-located BCH) records 'need_bch' with bch_ops_all,
        # and tier-ineligible depth-0 address does not mask eligible depth-1 diagnostic min_depth.
        tok_500 = {'prevout_hash': '71' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[5], 'token_data': tt.fungible(CATEGORY, 500)}
        dust_8 = [{'prevout_hash': f'{0x72 + i:02x}' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[5], 'token_data': None, 'is_frozen_coin': False, 'coinbase': False, 'slp_token': None} for i in range(8)]
        dust_utxos = {f'd{i}': c for i, c in enumerate(dust_8)}
        w_nq = _make_stub_wallet([addrs[5]], utxos={addrs[5]: dict(dust_utxos, t=tok_500)}, pub=pub)
        tf_nq = _make_stub_tf(unfused=[tok_500], buckets=[])
        with self.assertRaisesRegex(FusionError, 'no token coin fits'):
            tf_nq.chooser(w_nq, None, CATEGORY)(SimpleNamespace(num_components=23, _tiers_ver_at_greet=0), {Q: tier})
        self.assertEqual(tf_nq.nothing_fits_reason(w_nq, hex_c, token_wallet.outpoints([tok_500])), 'no_quantum')

        tok_el = dict(tok_500, token_data=tt.fungible(CATEGORY, 10))
        w_du = _make_stub_wallet([addrs[5]], utxos={addrs[5]: dict(dust_utxos, t=tok_el)}, pub=pub)
        tf_du = _make_stub_tf(unfused=[tok_el], buckets=bch_ok)
        with self.assertRaisesRegex(FusionError, 'not enough BCH'):
            tf_du.chooser(w_du, None, CATEGORY)(SimpleNamespace(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000, available_tiers=(10000,), _tiers_ver_at_greet=0), {10: make_tier(quantum=10)})
        self.assertEqual(tf_du.nothing_fits_reason(w_du, hex_c, token_wallet.outpoints([tok_el]), bch_ops=token_wallet.outpoints([bch_ok[0][1][0]] + dust_8)), 'need_bch')

        tok_d0_s = {'prevout_hash': 'd0' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[8], 'token_data': tt.fungible(CATEGORY, 1)}
        tok_d1_ok = {'prevout_hash': 'd1' * 32, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[9], 'token_data': tt.fungible(CATEGORY, 10)}
        tf_md = _make_stub_tf(depth_fn=lambda w, c, t: 0 if c is tok_d0_s else 1, at_depth_fn=lambda w, cs, d: d == 0 or not cs)
        self.assertEqual(tf_md.bch_funding_status(_make_stub_wallet(addrs[8:10], fuse_depth=2), [tok_d0_s, tok_d1_ok], buckets=bch_ok, token_tiers={10: make_tier(quantum=10)}),
                         (False, 1, 'need_bch'))

        # nothing_fits invalidates on shrinking BCH ops, restored historical parent, params_key bump,
        # stale expected_tiers_ver, and preserves newer generation entries across _finish_server_changed.
        w_nf = _make_stub_wallet([], fuse_depth=3)
        w_nf.transactions['child'] = object()
        w_nf.txo['child'] = {}
        w_nf._tx_history_generation = 5
        tf_nf = token_wallet.TokenFusing(SimpleNamespace(config={}, lock=threading.RLock(), fusions={}))
        tf_nf._record_nothing_fits(w_nf, hex_c, {('t', 0)}, {('b1', 0), ('b2', 0)}, reason='need_bch')
        self.assertTrue(tf_nf.fits_nothing(w_nf, hex_c, {('t', 0)}, bch_ops={('b1', 0), ('b2', 0)}))
        self.assertFalse(tf_nf.fits_nothing(w_nf, hex_c, {('t', 0)}, bch_ops={('b1', 0)}))
        w_nf.transactions['parent'] = object()
        w_nf._tx_history_generation += 1
        self.assertFalse(tf_nf.fits_nothing(w_nf, hex_c, {('t', 0)}, bch_ops={('b1', 0), ('b2', 0)}))
        v0 = tf_nf.tiers_version()
        tf_nf.update_server_tiers(tf_nf.get_server(), comms.get_current_genesis_hash(), {}, params_key=(23, 1000, 12, 1000, (10000,)))
        v1 = tf_nf.tiers_version()
        self.assertGreater(v1, v0)
        tf_nf._record_nothing_fits(w_nf, hex_c, {('t', 0)}, expected_tiers_ver=v0)
        self.assertFalse(tf_nf.fits_nothing(w_nf, hex_c, {('t', 0)}))
        with tf_nf._tiers_lock:
            tf_nf._tiers_version = 12
        tf_nf._record_nothing_fits(w_nf, hex_c, frozenset({('a0' * 32, 0)}), expected_tiers_ver=12, reason='no_plan')
        tf_nf._record_nothing_fits(w_nf, 'ff' * 32, frozenset({('a1' * 32, 0)}), expected_tiers_ver=10, reason='no_quantum')
        tf_nf._finish_server_changed(new_server=None, new_tiers_ver=11)
        self.assertEqual(tf_nf.nothing_fits_reason(w_nf, hex_c, frozenset({('a0' * 32, 0)})), 'no_plan')
        self.assertNotIn('ff' * 32, tf_nf.nothing_fits.get(w_nf, {}))

    def test_protocol_validation_electrumx_and_blame(self):
        import os
        import tempfile
        from electroncash.util import ServerError
        from .. import comms, validation
        from ..protocol import Protocol

        pub = gen_keypair()[2]
        addr_spk = Address.from_pubkey(pub).to_script()
        hex_c = token_wallet.category_hex(CATEGORY)

        # Protocol bounds: MAX_PLAYERS, duplicate commitments, invalid secp256k1 points,
        # MAX_TOKEN_AMOUNT, 100kB tx size, calc_utxos_hash cache invalidation, and aggregate gross BCH > MAX_MONEY.
        with self.assertRaisesRegex(FusionError, 'Too many players'):
            tt.check_commitments_count((tt.MAX_PLAYERS + 1) * 17, 17)
        dup_commit = token_pb.InitialCommitment(
            salted_component_hash=b'\xaa' * 32, amount_commitment=b'\x04' + b'\x11' * 64, communication_key=pub,
        ).SerializeToString()
        bad_pc = token_pb.PlayerCommit(
            initial_commitments=[dup_commit] * 2, excess_fee=12,
            pedersen_total_nonce=b'\x01' * 32, random_number_commitment=b'\x02' * 32,
            blind_sig_requests=[b'\x03' * 32] * 2,
        )
        with self.assertRaisesRegex(ValidationError, 'duplicate initial commitment'):
            validation.check_playercommit(bad_pc, 12, 10000, 2)
        for bad_pk in (b'\x04' + b'\x00' * 64, b'\x03' + b'\xff' * 32):
            c_bad = token_pb.Component(
                input=token_pb.InputComponent(prev_txid=b'\x01' * 32, prev_index=0, pubkey=bad_pk, amount=10000),
                salt_commitment=b'\x02' * 32,
            )
            with self.assertRaisesRegex(ValidationError, 'pubkey'):
                tt.check_component(c_bad, make_tier())

        # Aggregate token supply > MAX_TOKEN_AMOUNT rejected on both client and server; 100kB tx rejected.
        q_big = tt.MAX_TOKEN_AMOUNT // 12
        tier_big = make_tier(quantum=q_big, max_units=1, min_token_inputs=6, min_fused_outputs=12)
        comps_tok_over = []
        for i in range(13):
            ci = token_pb.Component(salt_commitment=sha256(f'ti{i}'.encode()))
            ci.input.prev_txid = sha256(f'ttx{i}'.encode())
            ci.input.prev_index = 0
            ci.input.pubkey = pub
            ci.input.amount = 1000
            ci.input.token.category = CATEGORY
            ci.input.token.amount = q_big
            comps_tok_over.append(ci.SerializeToString())
            co = token_pb.Component(salt_commitment=sha256(f'to{i}'.encode()))
            co.output.scriptpubkey = addr_spk
            co.output.amount = 1000
            co.output.token.category = CATEGORY
            co.output.token.amount = q_big
            comps_tok_over.append(co.SerializeToString())
        for i in range(10):
            comps_tok_over.append(token_pb.Component(salt_commitment=sha256(f'tb{i}'.encode()), blank=token_pb.BlankComponent()).SerializeToString())
        with self.assertRaisesRegex(FusionError, 'maximum token supply'):
            tt.check_before_signing(comps_tok_over, comps_tok_over[:2] + comps_tok_over[-4:], tier_big, len(comps_tok_over))
        ctrl_tok = token_server.TokenFusionController(SimpleNamespace(), 10000, [SimpleNamespace(kill=lambda r: None, dead=False) for _ in range(8)], '127.0.0.1', token_tier=tier_big)
        with self.assertRaisesRegex(FusionError, 'maximum token supply'):
            ctrl_tok.check_component_list(comps_tok_over[:26], skip_signatures=False)

        oversized_comps = []
        for i in range(720):
            ci = token_pb.Component(salt_commitment=sha256(f'ov{i}'.encode()))
            ci.input.prev_txid = sha256(f'ovtx{i}'.encode())
            ci.input.prev_index = 0
            ci.input.pubkey = pub
            ci.input.amount = 10000
            oversized_comps.append(ci.SerializeToString())
        self.assertGreater(tt.estimated_fusion_tx_size(oversized_comps, make_tier()), tt.MAX_STANDARD_TX_SIZE)
        ctrl_ov = token_server.TokenFusionController(SimpleNamespace(), 10000, [SimpleNamespace(kill=lambda r: None, dead=False) for _ in range(32)], '127.0.0.1', token_tier=None)
        with self.assertRaisesRegex(FusionError, 'standard size limit'):
            ctrl_ov.check_component_list(oversized_comps, skip_signatures=False)
        tx_b2, _ = tt.tx_from_components(comps_tok_over[:2] + [comps_tok_over[1]], b'\x09' * 32, tier_big)
        h_before = tt.calc_utxos_hash(tx_b2, use_cache=True)
        tx_b2.inputs()[0]['value'] += 1
        self.assertNotEqual(tt.calc_utxos_hash(tx_b2, use_cache=True), h_before)

        # Aggregate gross BCH > MAX_MONEY rejected by check_before_signing & server, while skip_signatures=True enters blame.
        tier_q1 = make_tier(quantum=1, min_input_value=800, max_input_value=2000)
        all_bch_over, my_bch_over = [], []
        for p_idx in range(6):
            v_p = 1_100_000_000_000_000 if p_idx < 2 else 150_000
            pk_p = gen_keypair()[2]
            spk_p = Address.from_pubkey(pk_p).to_script()
            c_tin = token_pb.Component(salt_commitment=bytes([0x01 + p_idx]) * 32,
                                       input=token_pb.InputComponent(prev_txid=bytes([0x50 + p_idx]) * 32, prev_index=0, pubkey=pk_p, amount=1000,
                                                                     token=token_pb.TokenData(category=CATEGORY, amount=2))).SerializeToString()
            c_bin = token_pb.Component(salt_commitment=bytes([0x11 + p_idx]) * 32,
                                       input=token_pb.InputComponent(prev_txid=bytes([0x60 + p_idx]) * 32, prev_index=0, pubkey=pk_p, amount=v_p)).SerializeToString()
            c_touts = [token_pb.Component(salt_commitment=bytes([0x21 + p_idx * 2 + k]) * 32,
                                          output=token_pb.OutputComponent(scriptpubkey=spk_p, amount=1000, token=token_pb.TokenData(category=CATEGORY, amount=1))).SerializeToString()
                       for k in range(2)]
            rem_p = v_p - 2556
            pb0 = rem_p // 4
            c_pouts = [token_pb.Component(salt_commitment=bytes([0x41 + p_idx * 4 + k]) * 32,
                                          output=token_pb.OutputComponent(scriptpubkey=spk_p, amount=(pb0 if k < 3 else rem_p - 3 * pb0))).SerializeToString()
                       for k in range(4)]
            c_blanks = [token_pb.Component(salt_commitment=bytes([0x80 + p_idx * 9 + k]) * 32, blank=token_pb.BlankComponent()).SerializeToString() for k in range(9)]
            p_comps = [c_tin, c_bin] + c_touts + c_pouts + c_blanks
            if p_idx == 5:
                my_bch_over = p_comps
            all_bch_over.extend(p_comps)
        with self.assertRaisesRegex(FusionError, 'maximum money supply'):
            tt.check_before_signing(all_bch_over, my_bch_over, tier_q1, len(all_bch_over), component_feerate=1000, min_excess_fee=12, my_excess_fee=1000)
        ctl_mo = object.__new__(token_server.TokenFusionController)
        ctl_mo.token_tier = tier_q1
        ctl_mo.clients = [object()] * 6
        ctl_mo.component_feerate = 1000
        def _abandon_err(msg):
            raise FusionError(msg)

        ctl_mo.abandon = _abandon_err
        with self.assertRaisesRegex(FusionError, 'maximum money supply'):
            ctl_mo.check_component_list(all_bch_over, skip_signatures=False)
        ctl_mo.check_component_list(all_bch_over, skip_signatures=True)

        # Server hello validation, pools_for MAX_SELECTED_QUANTA, independent PoolTag + no_ip=True,
        # wildcard category rejection, and tokens.json byte-size cap.
        for bad_h in (
            token_pb.ServerHello(num_components=23, component_feerate=999, min_excess_fee=12, max_excess_fee=300000, tiers=[10000]),
            token_pb.ServerHello(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000, tiers=[]),
            token_pb.ServerHello(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000, tiers=[10000, 10000]),
            token_pb.ServerHello(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000, tiers=[10000],
                                 token_tiers=[make_tier(), make_tier(category=OTHER_CATEGORY, quantum=0)]),
        ):
            with self.assertRaises(FusionError):
                token_client._validate_server_hello(bad_h)

        w_tag = SimpleNamespace(lock=threading.RLock(), cashfusion_tag=b'\x42' * 20)
        t_a = token_client._wallet_token_tag(w_tag, tt.VERSION, ('a.example', 8789, True), CATEGORY)
        self.assertEqual(t_a, token_client._wallet_token_tag(w_tag, tt.VERSION, ('a.example', 8789, True), CATEGORY))
        self.assertNotEqual(t_a, token_client._wallet_token_tag(w_tag, tt.VERSION, ('b.example', 8789, True), CATEGORY))
        self.assertNotEqual(t_a, sha256(w_tag.cashfusion_tag + CATEGORY)[:20])
        sent_join = []
        tf_jp = object.__new__(token_client.TokenFusion)
        tf_jp.category, tf_jp.protocol_version = CATEGORY, tt.VERSION
        tf_jp.server_host, tf_jp.server_port, tf_jp.server_ssl = '127.0.0.1', 8788, False
        tf_jp.plans = {(10000, Q): token_client.TokenTierPlan((10000,), (Q,), (), 0)}
        tf_jp.bch_tiers, tf_jp.token_tier_quanta = [10000], [Q]
        tf_jp.source_wallet_info = {_HashableObj(cashfusion_tag=b'\x01' * 20): (set(), set(), set())}
        tf_jp.inactive_time_limit = None
        tf_jp.print_error = tf_jp.check_stop = tf_jp.check_coins = lambda *a, **kw: None
        tf_jp.send = lambda msg: sent_join.append(msg)
        tf_jp.recv = _raiser(FusionError('stop_after_join'))
        with self.assertRaisesRegex(FusionError, 'stop_after_join'):
            tf_jp.register_and_wait()
        self.assertTrue(sent_join[0].tags[0].no_ip)

        w_cat = SimpleNamespace(storage={token_wallet.CATEGORIES_KEY: ['00' * 32, hex_c]})
        self.assertEqual(token_wallet.get_categories(w_cat), [hex_c])
        with self.assertRaisesRegex(ValueError, 'wildcard'):
            token_wallet.set_categories(SimpleNamespace(storage=SimpleNamespace(put=lambda k, v: None)), ['00' * 32])
        with tempfile.NamedTemporaryFile('wb', delete=False) as tmp:
            tmp.write('\u20ac'.encode('utf-8') * 400_000)
            tmp_path = tmp.name
        try:
            with self.assertRaisesRegex(ValueError, 'too large'):
                token_wallet.TokenFusing(SimpleNamespace(config=None)).start_server_from_args(SimpleNamespace(), ['127.0.0.1', '0', tmp_path])
        finally:
            os.unlink(tmp_path)

        orig_compat = server.compatibility.check
        server.compatibility.check = lambda: None
        self.addCleanup(setattr, server.compatibility, 'check', orig_compat)
        mock_net = SimpleNamespace(interface=SimpleNamespace(_cashtokens_supported=True, server='f:50002', server_version='Fulcrum 1.9.0'),
                                   synchronous_get=lambda req, timeout=5: {'cashtokens': True})
        srv_ext = token_server.TokenFusionServer(None, mock_net, '127.0.0.1', 0, [tier_big])
        self.addCleanup(srv_ext.stop)
        self.assertEqual(srv_ext.max_clients_for(token_server.TokenTierPool(10000, CATEGORY, q_big)), 12)
        with self.assertRaisesRegex(ValueError, 'uint64'):
            token_server.TokenFusionServer(None, mock_net, '127.0.0.1', 0, [make_tier()], tiers=(1 << 64,))
        with self.assertRaisesRegex(ValueError, 'unique'):
            token_server.TokenFusionServer(None, mock_net, '127.0.0.1', 0, [make_tier()], tiers=(10000, 10000))
        nine_exp = token_server.TokenFusionServer(None, mock_net, '127.0.0.1', 0, [make_tier(quantum=10 * (i + 1)) for i in range(9)])
        nine_wld = token_server.TokenFusionServer(None, mock_net, '127.0.0.1', 0, [make_tier(category=tt.WILDCARD_CATEGORY, quantum=10 * (i + 1)) for i in range(9)])
        self.addCleanup(nine_exp.stop)
        self.addCleanup(nine_wld.stop)
        msg_9q = token_pb.JoinPools(tiers=[10000], token_tier_category=CATEGORY, token_tier_quanta=[10 * (i + 1) for i in range(9)])
        for s9 in (nine_exp, nine_wld):
            with self.assertRaisesRegex(ValidationError, 'Too many CashTokenFusion quanta'):
                s9.pools_for(SimpleNamespace(ip='127.0.0.1'), msg_9q)
        msg_8q = token_pb.JoinPools(tiers=[10000], token_tier_category=CATEGORY, token_tier_quanta=[10 * (i + 1) for i in range(8)])
        self.assertEqual(len(nine_exp.pools_for(SimpleNamespace(ip='127.0.0.1'), msg_8q)), 8)

        # ElectrumX validation: NFT schema, listunspent schema/duplicates/heights/overflows, missing-tx RPC parsing, 65% deadline cap.
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(SimpleNamespace())
        for bad_nft in ({}, {'capability': 'none'}, {'capability': 'bogus', 'commitment': ''},
                        {'capability': 'mutable', 'commitment': 'abc'},
                        {'capability': 'mutable', 'commitment': 'aa' * (token.MAX_CONSENSUS_COMMITMENT_LENGTH + 1)}):
            with self.assertRaises(tt.UnexpectedServerResponse):
                tt.read_token_data({'category': hex_c, 'amount': '1', 'nft': bad_nft})
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt._validate_utxo_fields({'tx_hash': '11' * 32, 'tx_pos': 1 << 32, 'value': 1000, 'height': 10}, require_outpoint=True)
        inp_ex = token_pb.InputComponent(prev_txid=bytes.fromhex('19' * 32)[::-1], prev_index=0, pubkey=pub, amount=1000)
        iface_ok = SimpleNamespace(_cashtokens_supported=True)
        for bad_reply in (
            [{'tx_hash': '22' * 32, 'tx_pos': 0}],  # missing height/value
            [{'tx_hash': '19' * 32, 'tx_pos': 0, 'height': 0, 'value': 1000}, {'tx_hash': '19' * 32, 'tx_pos': 0, 'height': 5, 'value': 1000}],
            [{'tx_hash': '19' * 32, 'tx_pos': 0, 'height': 0, 'value': 1000}, {'tx_hash': '19' * 32, 'tx_pos': 1, 'height': 100, 'value': 1000}],
            [{'tx_hash': '19' * 32, 'tx_pos': 0, 'height': 100, 'value': tt.MAX_MONEY}, {'tx_hash': '19' * 32, 'tx_pos': 1, 'height': 100, 'value': 1000}],
            [{'tx_hash': 'a1' * 32, 'tx_pos': 0, 'height': 100, 'value': tt.MAX_MONEY // 2 + 1}, {'tx_hash': 'a2' * 32, 'tx_pos': 0, 'height': 100, 'value': tt.MAX_MONEY // 2 + 1}],
            [{'tx_hash': 'a1' * 32, 'tx_pos': 0, 'height': 100, 'value': 1000, 'token_data': {'category': hex_c, 'amount': str(1 << 62)}},
             {'tx_hash': 'a2' * 32, 'tx_pos': 0, 'height': 100, 'value': 1000, 'token_data': {'category': hex_c, 'amount': str(1 << 62)}}],
        ):
            with self.assertRaises(tt.UnexpectedServerResponse):
                tt.check_input_electrumx(SimpleNamespace(interface=iface_ok, synchronous_get=lambda req, timeout=5, r=bad_reply: r), inp_ex)
        dup_vout = {'txid': '19' * 32, 'confirmations': 5, 'vout': [
            {'n': 0, 'value': 0.00001000, 'scriptPubKey': {'hex': addr_spk.hex()}},
            {'n': 0, 'value': 0.00002000, 'scriptPubKey': {'hex': addr_spk.hex()}},
        ]}
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt._check_vout_against_input(dup_vout, Address.from_pubkey(pub), '19' * 32, 0, inp_ex)

        # Missing-tx RPC error classification (ambiguous/malformed/cyclic/null-message rejected; canonical accepted).
        class _ConflictingStrExc(Exception):
            code, server_msg = -5, 'backend unavailable'
            def __str__(self): return 'tx not found'
        cyc_d = {'code': -5, 'message': 'transaction not found'}
        cyc_d['error'] = cyc_d
        for false_err in (
            RuntimeError('transaction not found in local cache'),
            RuntimeError('code -5: transaction not found in mempool'),
            ServerError({'code': -5, 'message': 'No such mempool or blockchain transaction. Use -txindex to enable blockchain transaction queries.'}),
            RuntimeError({'code': -5, 'message': 'tx not found', 'data': [{'code': -32603, 'message': 'backend unavailable'}]}),
            _ConflictingStrExc(),
            RuntimeError({'code': True, 'message': 'tx not found'}),
            RuntimeError({'code': '-5', 'message': 'tx not found'}),
            RuntimeError({'code': -5, 'message': 'tx not found', 'data': {'detail': 'pruned'}}),
            Exception({'code': None, 'message': 'transaction not found'}),
            Exception(cyc_d),
            Exception({'code': -5, 'message': None, 'data': 'tx not found'}),
            Exception({'code': -5, 'data': 'tx not found'}),
            Exception({'code': -5, 'message': 'tx not found', 'data': 'timeout'}),
        ):
            self.assertFalse(tt._is_missing_tx_error(false_err))
        shared_d = {'code': -5, 'message': 'transaction not found'}
        shared_exc = Exception(shared_d)
        shared_exc.server_msg = shared_d
        for true_err in (
            RuntimeError('No such mempool or blockchain transaction'),
            ServerError({'code': -5, 'message': 'No such mempool or blockchain transaction. Use gettransaction for wallet transactions.'}),
            RuntimeError({'code': -5, 'message': 'tx not found', 'data': []}),
            Exception({'code': -5, 'message': 'tx not found', 'data': None}),
            shared_exc,
        ):
            self.assertTrue(tt._is_missing_tx_error(true_err))

        # listunspent receives at most 65% of deadline so fallback transaction.get still catches missing tx.
        seen_tmo, fake_tm = [], [500.0]
        orig_tt_mono = tt.time.monotonic
        tt.time.monotonic = lambda: fake_tm[0]
        try:
            def _sync_tmo(req, timeout=5):
                seen_tmo.append((req[0], timeout))
                if req[0] == 'blockchain.scripthash.listunspent':
                    fake_tm[0] += timeout
                    raise RuntimeError('listunspent timed out')
                raise RuntimeError({'code': -5, 'message': 'No such mempool or blockchain transaction'})
            with self.assertRaisesRegex(ValidationError, 'missing or spent'):
                tt.check_input_electrumx(SimpleNamespace(interface=iface_ok, synchronous_get=_sync_tmo), inp_ex, timeout=5.0)
        finally:
            tt.time.monotonic = orig_tt_mono
        self.assertEqual([m for m, _ in seen_tmo], ['blockchain.scripthash.listunspent', 'blockchain.transaction.get'])
        self.assertLess(seen_tmo[0][1], 5.0)
        self.assertGreater(seen_tmo[1][1], 1.0)

        # Server pools, ResultsCollector, WaitingPool promotion, expired client detach, duplicate input & blame floors.
        rc0 = server.ResultsCollector(0, done_on_fail=False)
        self.assertTrue(rc0.done_ev.is_set() and rc0.gather(deadline=time.monotonic() + 60) == [])
        col_tr = server.ResultsCollector(1, done_on_fail=False)
        cli_tr = _HashableObj(dead=False)
        try:
            with col_tr.track(cli_tr):
                raise RuntimeError('disconnect mid-blame')
        except RuntimeError:
            pass
        self.assertTrue(col_tr.done_ev.is_set() and cli_tr in col_tr.failed_clients)

        wp = server.WaitingPool(fill_threshold=2, tag_max=10)
        tag1 = server.ClientTag('1.2.3.4', b'', 1)
        blocker = _HashableObj(tags=[tag1])
        for c in [_HashableObj(tags=[server.ClientTag(f'1.2.3.{i}', b'', 1)]) for i in range(4)] + [blocker]:
            self.assertTrue(wp.add(c))
        for _ in range(3):
            self.assertFalse(wp.add(_HashableObj(tags=[tag1])))
        wp.remove(blocker)
        wp.try_move_from_queue(max_pool=5)
        self.assertEqual((len(wp.pool), len(wp.queue)), (5, 2))

        # Expired waiting client is detached BEFORE client.error('waiting timeout') runs.
        srv_exp = token_server.TokenFusionServer(None, SimpleNamespace(interface=iface_ok), '127.0.0.1', 0, (make_tier(),))
        self.addCleanup(srv_exp.listensock.close)
        srv_exp.max_wait_time = -1.0
        pool_at_err = []
        exp_msgs = iter([token_pb.ClientHello(version=tt.VERSION, genesis_hash=b''),
                         token_pb.JoinPools(tiers=[10000], token_tier_category=CATEGORY, token_tier_quanta=[Q])])
        class _ExpCli:
            connection = SimpleNamespace(socket=SimpleNamespace(getpeername=lambda: ('127.0.0.1', 44444)))
            def recv(self, *n, timeout=None): return next(exp_msgs)
            def send(self, m, timeout=None): pass
            def print_error(self, *a): pass
            def error(self, m):
                key = token_server.TokenTierPool(10000, CATEGORY, Q)
                pool_at_err.append((m, self in srv_exp.waiting_pools[key].pool, self._waiting_pools))
                raise FusionError(m)
        with self.assertRaisesRegex(FusionError, 'waiting timeout'):
            srv_exp.new_client_job(_ExpCli())
        self.assertEqual(pool_at_err, [('waiting timeout', False, None)])

        # duplicate_input_outpoint_counts multiplicity, CovertServer._phase_gen, attrition & pre-blame neutral abandon floors.
        dup_ci = token_pb.Component(salt_commitment=sha256(b'd3a'),
                                    input=token_pb.InputComponent(prev_txid=b'\x77' * 32, prev_index=0, pubkey=pub, amount=1000))
        d3 = [token_pb.Component(salt_commitment=sha256(f'd3{k}'.encode()), input=dup_ci.input).SerializeToString() for k in range(3)]
        self.assertEqual(tt.duplicate_input_outpoint_counts(d3), {(b'\x77' * 32, 0): 3})
        csrv = token_server.TokenCovertServer('127.0.0.1', make_tier(), port=0)
        self.addCleanup(csrv.stop)
        g0 = csrv._phase_gen
        csrv.start_components(pub, FEERATE)
        g1 = csrv._phase_gen
        csrv.end_components()
        csrv.start_signatures([b'\x00' * 32], [pub])
        self.assertTrue(g0 < g1 < csrv._phase_gen)

        ctrl_attr = token_server.TokenFusionController(SimpleNamespace(), 10000, [SimpleNamespace(dead=False, kill=lambda r: None) for _ in range(8)], '127.0.0.1', token_tier=make_tier(min_token_inputs=20))
        with self.assertRaisesRegex(FusionError, 'too few remaining live players'):
            ctrl_attr.check_client_count()

        # Pre-blame neutral abandon (<4*num_components or <4 inputs) and ambiguous multi-input blame zone.
        tctl = token_server.TokenFusionController(SimpleNamespace(), 10000, [SimpleNamespace(dead=False, kill=lambda r=None: None) for _ in range(8)], '127.0.0.1', token_tier=make_tier())
        def _mk_comp_set(total, n_in):
            res = []
            for idx_i in range(total):
                cm = token_pb.Component(salt_commitment=sha256(f'c{total}-{n_in}-{idx_i}'.encode()))
                if idx_i < n_in:
                    cm.input.prev_txid = sha256(f'tx{total}-{n_in}-{idx_i}'.encode())
                    cm.input.prev_index, cm.input.pubkey, cm.input.amount = 0, pub, 1000
                else:
                    cm.blank.CopyFrom(token_pb.BlankComponent())
                res.append(cm.SerializeToString())
            return res
        with self.assertRaisesRegex(FusionError, 'too few covert components to enter blame safely'):
            tctl.check_component_list(_mk_comp_set(69, 6), skip_signatures=True)
        with self.assertRaisesRegex(FusionError, 'too few covert components to enter blame safely'):
            tctl.check_component_list(_mk_comp_set(92, 3), skip_signatures=True)
        ctl_amb = object.__new__(token_server.TokenFusionController)
        ctl_amb.token_tier, ctl_amb.clients = make_tier(), [SimpleNamespace(dead=False) for _ in range(6)]
        ctl_amb.abandon = _abandon_err
        ctl_amb.check_component_list(_mk_comp_set(130, 4), skip_signatures=True)
        self.assertTrue(ctl_amb._blame_input_floor_ambiguous)
        ctl_amb.check_component_list(_mk_comp_set(130, tt.MIN_BLAME_FOREIGN_PLAYERS + server.Params.num_components), skip_signatures=True)
        self.assertFalse(ctl_amb._blame_input_floor_ambiguous)

        # Same-client duplicate input kills duplicate claimant BEFORE ElectrumX lookup error,
        # and blame deadline kills stalled blame sender while sparing timely sender in Pass-2 verification.
        comp_d1 = token_pb.Component(salt_commitment=b'\x01' * 32, input=token_pb.InputComponent(prev_txid=bytes(range(10, 42)), prev_index=0, pubkey=pub, amount=10000))
        comp_d2 = token_pb.Component(salt_commitment=b'\x02' * 32, input=comp_d1.input)
        c0_blobs = {bytes([10, 0]) * 16, bytes([10, 1]) * 16}
        class _DupCli:
            def __init__(self, idx):
                self.idx, self.dead, self.killed, self.seed, self.proofs_rcvd = idx, False, [], bytes([idx + 1]) * 32, []
            def addjob(self, fn, *a):
                if self.dead: return False
                fn(self, *a)
                return True
            def send(self, msg, timeout=None):
                if isinstance(msg, pb.TheirProofsList): self.proofs_rcvd = list(msg.proofs)
            def recv(self, *names, timeout=None):
                if 'playercommit' in names:
                    return pb.PlayerCommit(initial_commitments=[bytes([self.idx + 10, j]) * 16 for j in range(2)], excess_fee=12,
                                           pedersen_total_nonce=b'\x01' * 32, random_number_commitment=sha256(self.seed),
                                           blind_sig_requests=[b'\x02' * 32, b'\x03' * 32])
                if 'myproofslist' in names: return pb.MyProofsList(encrypted_proofs=[b'p0', b'p1'], random_number=self.seed)
                return pb.Blames(blames=[pb.Blames.BlameProof(which_proof=i, blame_reason='dup') for i in range(len(self.proofs_rcvd))])
            def kill(self, reason=None):
                self.dead = True
                self.killed.append(reason)

            def error(self, msg):
                self.dead = True
                raise FusionError(msg)
        d_clients = [_DupCli(i) for i in range(4)]
        ctl_dup = token_server.TokenFusionController(SimpleNamespace(), 10000, d_clients, '127.0.0.1', token_tier=make_tier())
        ctl_dup.last_hash = b'\x00' * 32
        ctl_dup.check_playercommit = lambda msg: [SimpleNamespace(salted_component_hash=sha256(c)) for c in msg.initial_commitments]
        ctl_dup.sendall = lambda *a, **kw: None
        ctl_dup.validate_blame = lambda b, e, src, dst, ac, bc: (comp_d1.input if src in c0_blobs else token_pb.InputComponent(prev_txid=b'\x99' * 32, prev_index=0, pubkey=pub, amount=10000))
        ctl_dup.check_input = _raiser(RuntimeError('electrumx timeout'))
        extra_dc = {token_pb.Component(salt_commitment=bytes([0x50 + k]) * 32, input=token_pb.InputComponent(prev_txid=bytes([0x60 + k]) * 32, prev_index=k, pubkey=pub, amount=10000)).SerializeToString(): (('i', 10 + k), 0) for k in range(2)}
        extra_dc.update({token_pb.Component(salt_commitment=bytes([0x70 + k]) * 32, blank=token_pb.BlankComponent()).SerializeToString(): (('b', k), 0) for k in range(4)})
        saved_p = (server.Params.num_components, server.Params.min_safe_clients, server.Params.min_excess_fee,
                   Protocol.T_START_COMPS, Protocol.TS_EXPECTING_COVERT_COMPONENTS, Protocol.TS_EXPECTING_COMMITMENTS,
                   Protocol.STANDARD_TIMEOUT, Protocol.BLAME_VERIFY_TIME)
        try:
            server.Params.num_components, server.Params.min_safe_clients = 2, 2
            Protocol.T_START_COMPS, Protocol.TS_EXPECTING_COVERT_COMPONENTS = 0.0, 0.01
            Protocol.TS_EXPECTING_COMMITMENTS, Protocol.STANDARD_TIMEOUT, Protocol.BLAME_VERIFY_TIME = 1.0, 0.5, 0.5
            ctl_dup.run_round(SimpleNamespace(start_components=lambda *a: None,
                                              end_components=lambda: {comp_d1.SerializeToString(): (('i', 1), 0), comp_d2.SerializeToString(): (('i', 2), 0), **extra_dc}))
            self.assertTrue(d_clients[0].dead and any('duplicate input' in str(r) for r in d_clients[0].killed))
            self.assertFalse(d_clients[1].dead or d_clients[2].dead)

            # Blame deadline kills stalled blame sender while sparing timely sender still in check_input.
            c2_rel, c1_rel = threading.Event(), threading.Event()
            commit_blobs = []
            for ci in range(2):
                salt = bytes([ci + 1]) * 32
                cm = pb.Component(salt_commitment=sha256(salt), blank={}).SerializeToString()
                pt = Protocol.PEDERSEN.commit(0)
                ic = pb.InitialCommitment(salted_component_hash=sha256(salt + cm), amount_commitment=pt.P_uncompressed, communication_key=gen_keypair()[2]).SerializeToString()
                commit_blobs.append((ic, int(pt.nonce).to_bytes(32, 'big')))
            class _BlameCli:
                def __init__(self, idx, stall):
                    self.idx, self.stall, self.dead, self.killed_reasons, self.ip, self._threads = idx, stall, False, [], f'127.0.0.{idx + 10}', []
                def addjob(self, fn, *a):
                    if self.dead: return False
                    t = threading.Thread(target=lambda: self._run(fn, a), daemon=True)
                    self._threads.append(t)
                    t.start()
                    return True
                def _run(self, fn, a):
                    try: fn(self, *a)
                    except Exception: pass
                def send(self, m, timeout=None): pass
                def recv(self, exp, timeout=None):
                    if exp == 'playercommit':
                        ic, nb = commit_blobs[self.idx]
                        return pb.PlayerCommit(initial_commitments=[ic], excess_fee=0, pedersen_total_nonce=nb,
                                               random_number_commitment=sha256(bytes([self.idx + 7]) * 32), blind_sig_requests=[b'\x01' * 32])
                    if exp == 'myproofslist':
                        return pb.MyProofsList(encrypted_proofs=[b'\xaa' * 129], random_number=bytes([self.idx + 7]) * 32)
                    if self.stall:
                        c2_rel.wait(timeout=5)
                        raise FusionError('disconnected late')
                    return pb.Blames(blames=[pb.Blames.BlameProof(which_proof=0, session_key=b'\x01' * 32, blame_reason='chk')])
                def error(self, m): raise FusionError(m)
                def kill(self, reason=None, immediate=False):
                    self.dead = True
                    self.killed_reasons.append(reason)
            bc1, bc2 = _BlameCli(0, False), _BlameCli(1, True)
            ctl_bl = server.FusionController(SimpleNamespace(), 10000, [bc1, bc2], '127.0.0.1')
            ctl_bl.last_hash = b'\x00' * 32
            ctl_bl.validate_blame = lambda *a: pb.InputComponent(prev_txid=b'\x11' * 32, prev_index=0, pubkey=pub, amount=10000)

            def _slow_check_input(inp, timeout=5):
                c1_rel.wait(timeout=5)
                raise RuntimeError('interrupted')

            ctl_bl.check_input = _slow_check_input
            server.Params.num_components, server.Params.min_excess_fee = 1, 0
            Protocol.T_START_COMPS, Protocol.TS_EXPECTING_COVERT_COMPONENTS = 0.01, 0.03
            Protocol.STANDARD_TIMEOUT, Protocol.BLAME_VERIFY_TIME = 0.15, 0.05
            try:
                self.assertFalse(bool(ctl_bl.run_round(SimpleNamespace(start_components=lambda *a: None, end_components=lambda: {}))))
                self.assertFalse(bc1.dead)
                self.assertTrue(bc2.dead and 'did not submit blames' in bc2.killed_reasons)
            finally:
                c2_rel.set()
                c1_rel.set()
                for t in bc1._threads + bc2._threads:
                    t.join(timeout=1)
        finally:
            (server.Params.num_components, server.Params.min_safe_clients, server.Params.min_excess_fee,
             Protocol.T_START_COMPS, Protocol.TS_EXPECTING_COVERT_COMPONENTS, Protocol.TS_EXPECTING_COMMITMENTS,
             Protocol.STANDARD_TIMEOUT, Protocol.BLAME_VERIFY_TIME) = saved_p

    def test_client_gates_reconciliation_and_coin_checks(self):
        import socket
        from .. import comms, connection, covert, fusion as fusion_mod
        from ..fusion import Fusion

        addrs = [Address.from_P2PKH_hash(hash160(f'gate-{i}'.encode())) for i in range(6)]
        sec1, _pu1, pub1 = gen_keypair()
        addr1 = Address.from_pubkey(pub1)
        tier = make_tier()

        # check_coins: removed-from-txo, re-added spend via hist_gen & live get_addr_utxo, BCMR identity,
        # unconfirmed TokenFusion vs plain Fusion, frozen address/coin, new co-located coin, depth/coinbase/prior-fusion changes.
        tx_fund, tx_spend = 'aa' * 32, 'bb' * 32
        stub_tx = SimpleNamespace(inputs=lambda: [], outputs=lambda tokens=False: [])
        f_chk = object.__new__(Fusion)
        f_chk._checked_history_gen = {}
        f_chk.require_confirmed_inputs = False
        w_rm = _HashableObj(lock=threading.RLock(), transactions={tx_fund: stub_tx}, txi={}, txo={}, _tx_history_generation=1)
        f_chk.source_wallet_info = {w_rm: ({f'{tx_fund}:0'}, {tx_fund}, set())}
        with self.assertRaisesRegex(FusionError, 'input missing'):
            f_chk.check_coins()

        live_utxos = {f'{tx_fund}:0': {'prevout_hash': tx_fund, 'prevout_n': 0}}
        w_sp = _HashableObj(lock=threading.RLock(), transactions={tx_fund: stub_tx, tx_spend: stub_tx}, txi={},
                            txo={tx_fund: {addrs[0]: [(0, 10000, False)]}}, _tx_history_generation=1,
                            get_addr_utxo=lambda a: dict(live_utxos) if a == addrs[0] else {})
        f_chk._checked_history_gen = {}
        f_chk.source_wallet_info = {w_sp: ({f'{tx_fund}:0'}, {tx_fund}, set())}
        f_chk.check_coins()
        w_sp.txi[tx_spend] = {addrs[0]: [(f'{tx_fund}:0', 10000)]}
        w_sp._tx_history_generation += 1
        with self.assertRaisesRegex(FusionError, 'input spent'):
            f_chk.check_coins()
        f_chk._checked_history_gen[w_sp] = w_sp._tx_history_generation
        f_chk.source_wallet_info[w_sp][2].add(tx_spend)
        live_utxos.clear()
        with self.assertRaisesRegex(FusionError, 'input spent'):
            f_chk.check_coins()

        # BCMR identity & unconfirmed coin checks on TokenFusion vs plain Fusion.
        ident_tx, unconf_tx = '21' * 32, '22' * 32
        w_iu = _HashableObj(lock=threading.RLock(), get_tx_height=lambda t: (0 if t == unconf_tx else 100), txi={},
                            txo={ident_tx: {addrs[0]: [(0, 1000, False)]}, unconf_tx: {addrs[1]: [(0, 1000, False)]}},
                            transactions={ident_tx: stub_tx, unconf_tx: stub_tx}, _tx_history_generation=1)
        orig_ident = token_wallet.identity_outpoints
        token_wallet.identity_outpoints = lambda w: {(ident_tx, 0)}
        try:
            tf_c = object.__new__(token_client.TokenFusion)
            tf_c._checked_history_gen = {}
            tf_c.source_wallet_info = {w_iu: ({f'{ident_tx}:0'}, {ident_tx}, set())}
            with self.assertRaisesRegex(FusionError, 'identity'):
                tf_c.check_coins()
            tf_c._checked_history_gen = {}
            tf_c.source_wallet_info = {w_iu: ({f'{unconf_tx}:0'}, {unconf_tx}, set())}
            with self.assertRaisesRegex(FusionError, 'unconfirmed'):
                tf_c.check_coins()
            pf_c = object.__new__(Fusion)
            pf_c._checked_history_gen = {}
            pf_c.source_wallet_info = {w_iu: ({f'{unconf_tx}:0'}, {unconf_tx}, set())}
            pf_c.check_coins()
        finally:
            token_wallet.identity_outpoints = orig_ident

        # Frozen address, permanently frozen coin, newly arrived co-located coin on token or external BCH addr,
        # coinbase preference change, mid-wait depth mismatch, lowered fuse_depth, and newly recognized prior fusion.
        tx_c, tx_b = 'a1' * 32, 'b1' * 32
        tok_c = {'prevout_hash': tx_c, 'prevout_n': 0, 'value': 1000, 'height': 100, 'address': addrs[0], 'is_frozen_coin': True, 'coinbase': False, 'token_data': tt.fungible(CATEGORY, Q)}
        bch_c = {'prevout_hash': tx_b, 'prevout_n': 0, 'value': 200000, 'height': 100, 'address': addrs[1], 'is_frozen_coin': True, 'coinbase': False, 'slp_token': None, 'token_data': None}
        utxos_ex = {addrs[0]: {f'{tx_c}:0': tok_c}, addrs[1]: {f'{tx_b}:0': bch_c}}
        cb_pref = {'autofuse_coinbase': True}
        depth_cfg = {'depth': 3}
        w_ex = _HashableObj(
            lock=threading.RLock(), txi={}, transactions={tx_c: stub_tx, tx_b: stub_tx},
            txo={tx_c: {addrs[0]: [(0, 1000, False)]}, tx_b: {addrs[1]: [(0, 200000, False)]}},
            frozen_coins=set(), frozen_addresses={addrs[0]}, get_local_height=lambda: 200,
            is_coinbase_height_immature=lambda h, m: False, get_tx_height=lambda _t: (100, 10, 0),
            storage=SimpleNamespace(get=lambda k, d=None: (cb_pref['autofuse_coinbase'] if 'coinbase' in k else (depth_cfg['depth'] if k == token_wallet.FUSE_DEPTH_KEY else d))),
            get_addr_utxo=lambda a: dict(utxos_ex.get(a, {})), _tx_history_generation=1,
        )
        sess = object.__new__(token_client.TokenFusion)
        sess.category, sess.token_amounts, sess._checked_history_gen, sess._selection_provenance = CATEGORY, {(tx_c, 0): Q}, {}, None
        sess.source_wallet_info = {w_ex: ({f'{tx_c}:0', f'{tx_b}:0'}, {tx_c, tx_b}, set())}
        with self.assertRaisesRegex(FusionError, 'address frozen'):
            sess.check_coins()
        w_ex.frozen_addresses.clear()
        w_ex.frozen_coins.add(f'{tx_c}:0')
        with self.assertRaisesRegex(FusionError, 'input frozen'):
            sess.check_coins()
        w_ex.frozen_coins.clear()
        utxos_ex[addrs[1]]['b2' * 32 + ':0'] = dict(tok_c, prevout_hash='b2' * 32, address=addrs[1], is_frozen_coin=False)
        with self.assertRaisesRegex(FusionError, 'new co-located coin on external BCH input address'):
            sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_b}:0'}, frozenset())
        del utxos_ex[addrs[1]]['b2' * 32 + ':0']
        utxos_ex[addrs[0]]['cb' * 32 + ':0'] = dict(bch_c, prevout_hash='cb' * 32, address=addrs[0], coinbase=True)
        cb_pref['autofuse_coinbase'] = False
        with self.assertRaisesRegex(FusionError, 'ineligible coinbase on token input address'):
            sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_b}:0', 'cb' * 32 + ':0'}, frozenset())
        del utxos_ex[addrs[0]]['cb' * 32 + ':0']
        cb_pref['autofuse_coinbase'] = True

        live_td, live_bd, ftxs = [1], [1], [set()]
        sess._selection_provenance = {
            'wallet': w_ex, 'prov_key': token_wallet._wallet_provenance_key(w_ex), 'token_depth': 1,
            'token_ops': frozenset({(tx_c, 0)}), 'bch_ops': frozenset({(tx_b, 0)}),
            'all_addrs': frozenset({addrs[0], addrs[1]}),
            'token_fusing': SimpleNamespace(_coin_depth=lambda w, c, t: live_td[0], _at_depth=lambda w, cs, d: live_bd[0] >= d, fusion_txids_for=lambda w, cs: ftxs[0]),
        }
        sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_b}:0'}, frozenset())
        w_ex._tx_history_generation = 2
        live_td[0] = 2
        with self.assertRaisesRegex(FusionError, 'companion BCH depth no longer matches'):
            sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_b}:0'}, frozenset())
        live_td[0] = 1
        depth_cfg['depth'] = 1
        with self.assertRaisesRegex(FusionError, 'already reached target fusion depth'):
            sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_b}:0'}, frozenset())
        depth_cfg['depth'] = 3
        bch_sh = dict(bch_c, prevout_hash=tx_c, prevout_n=1)
        utxos_ex[addrs[1]] = {f'{tx_c}:1': bch_sh}
        sess._selection_provenance['bch_ops'] = frozenset({(tx_c, 1)})
        ftxs[0] = {tx_c}
        with self.assertRaisesRegex(FusionError, 'newly recognized prior fusion'):
            sess._check_extra_coins_locked(w_ex, {f'{tx_c}:0', f'{tx_c}:1'}, frozenset())

        # set_fuse_depth acquires wallet.lock, and lowering fuse_depth mid-chooser aborts.
        lock_ev = []
        class _TrackLock:
            def __enter__(self): lock_ev.append('in')
            def __exit__(self, *a): lock_ev.append('out')
        st_fd = {token_wallet.FUSE_DEPTH_KEY: 2}
        w_fd = _make_stub_wallet(addrs[:2], pub=pub1)
        w_fd.lock = _TrackLock()
        w_fd.storage = SimpleNamespace(get=lambda k, d=None: st_fd.get(k, d), put=lambda k, v: st_fd.__setitem__(k, v))
        token_wallet.set_fuse_depth(w_fd, 2)
        self.assertEqual(lock_ev, ['in', 'out'])
        tf_fd = _make_stub_tf(unfused=[tok_c], depth_fn=lambda w, c, t: 1)
        def _bch_mutating_depth(w, min_depth=0, buckets=None):
            st_fd[token_wallet.FUSE_DEPTH_KEY] = 1
            return [(addrs[1], [bch_c])]

        tf_fd.bch_buckets = _bch_mutating_depth
        with self.assertRaisesRegex(FusionError, 'target fusion depth changed'):
            tf_fd.chooser(w_fd, None, CATEGORY)(SimpleNamespace(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000, available_tiers=(10000,), _tiers_ver_at_greet=0, add_coins_from_wallet=lambda *a: None), {Q: tier})

        # Lifecycle & post-sign reconciliation: chooser/on_no_plan cleared, post-FusionBegin soft stop,
        # _begin_running atomicity, pre-connect soft stop silent on server_status, exposed sigs keep output reserved.
        called_ch = []
        f_cl = SimpleNamespace(chooser=lambda fu, ts: called_ch.append(ts), token_tiers={Q: tier}, on_no_plan=lambda: None, token_amounts={('00' * 32, 0): Q})
        token_client.TokenFusion.choose_coins(f_cl)
        self.assertEqual((len(called_ch), f_cl.chooser), (1, None))
        tf_clr = object.__new__(token_client.TokenFusion)
        tf_clr.source_wallet_info, tf_clr.coins, tf_clr.keypairs, tf_clr.token_amounts = {}, {}, {}, {('00' * 32, 0): Q}
        tf_clr.chooser = tf_clr.on_no_plan = lambda *a: None
        tf_clr.clear_coins()
        self.assertIsNone(tf_clr.chooser)
        self.assertIsNone(tf_clr.on_no_plan)

        # _begin_running honors soft stop when waiting, ignores soft stop when already running.
        f_br = object.__new__(Fusion)
        f_br._stop_lock = threading.RLock()
        f_br.stopping, f_br.stopping_if_not_running, f_br.status = False, False, ('waiting', 'Registered')
        f_br.stop('disabled', not_if_running=True)
        with self.assertRaisesRegex(FusionError, 'disabled'):
            f_br._begin_running()
        f_br.status = ('running', 'active')
        f_br._begin_running()
        self.assertEqual(f_br.status[0], 'running')

        # Exposed signatures / address history keep output address reserved on failure while releasing input freezes,
        # and pre-connect soft stop does not report a server failure.
        orig_compat = fusion_mod.compatibility.check
        orig_open = fusion_mod.open_connection
        fusion_mod.compatibility.check = lambda: None
        try:
            unres, unfrz = [], []
            fw = _HashableObj(lock=threading.RLock(), transactions={}, network=None,
                              get_address_history=lambda a: [('ab' * 32, 0)] if a == addrs[1] else [],
                              get_addr_utxo=lambda a: {},
                              set_frozen_coin_state=lambda cs, fr: unfrz.append((len(cs), fr)),
                              unreserve_change_address=lambda a: unres.append(a),
                              is_wallet_address=lambda a: True)
            f_exp = object.__new__(Fusion)
            f_exp._stop_lock = threading.Lock()
            f_exp.weak_plugin = lambda: None
            f_exp.target_wallet = fw
            f_exp.coins = [((addrs[0], '11' * 32, 0), {'address': addrs[0], 'prevout_hash': '11' * 32, 'prevout_n': 0})]
            f_exp.keypairs, f_exp.source_wallet_info = {}, {fw: ({'11' * 32 + ':0'}, {'11' * 32}, set())}
            f_exp.outputs = [(1000, addrs[1])]
            f_exp.txid = f_exp._signed_txid = None
            f_exp._signatures_sent, f_exp.roundcount, f_exp.stopping, f_exp.stopping_if_not_running = False, 0, False, False
            f_exp.server_host, f_exp.server_port, f_exp.server_ssl, f_exp.tor_host, f_exp.tor_port = '127.0.0.1', 8788, False, None, None
            f_exp.status = ('setup', '')
            f_exp.print_error = f_exp.notify_server_status = f_exp.check_coins = f_exp.allocate_outputs = f_exp.greet = f_exp.register_and_wait = lambda *a, **kw: None
            f_exp.start_covert = lambda: SimpleNamespace(stop=lambda: None)
            rc = [0]
            def _rr(_cov):
                rc[0] += 1
                if rc[0] == 1:
                    f_exp._signatures_sent = True
                    return False
                raise FusionError('disconnect')
            f_exp.run_round = _rr
            class _Ctx:
                def __enter__(self): return object()
                def __exit__(self, *a): return False
            fusion_mod.open_connection = lambda *a, **kw: _Ctx()
            f_exp.run()
            self.assertEqual((f_exp.status[0], unfrz, unres), ('failed', [(1, False)], []))

            # Pre-connect soft stop does not notify server failure.
            notified = []
            f_pre = object.__new__(Fusion)
            for attr, val in (('_sig_gate_lock', threading.Lock()), ('_comp_gate_lock', threading.Lock()),
                              ('_stop_lock', threading.RLock()), ('_sig_gate_open', False), ('_comp_gate_open', False),
                              ('_sig_inflight', 0), ('_comp_inflight', 0), ('_sig_inflight_conns', {}), ('_comp_inflight_conns', {}),
                              ('stopping', False), ('stopping_if_not_running', False), ('stop_reason', 'stopped'),
                              ('_signatures_sent', False), ('_signed_txid', None), ('status', ('setup', None)),
                              ('tor_host', None), ('tor_port', None), ('outputs', []), ('source_wallet_info', {}),
                              ('coins', {}), ('keypairs', {})):
                setattr(f_pre, attr, val)
            f_pre._sig_gate_cond = threading.Condition(f_pre._sig_gate_lock)
            f_pre._comp_gate_cond = threading.Condition(f_pre._comp_gate_lock)
            f_pre.print_error = f_pre.clear_coins = lambda *a, **kw: None
            f_pre.notify_server_status = lambda ok, st=None: notified.append((ok, st))
            f_pre.stop('autofusing disabled', not_if_running=True)
            f_pre.run()
            self.assertEqual((notified, f_pre.status), ([], ('failed', 'autofusing disabled')))
        finally:
            fusion_mod.compatibility.check = orig_compat
            fusion_mod.open_connection = orig_open

        # CovertSubmitter Tor per-connection creds, failed spare cleanup, CovertSlot lock/error classification.
        seen_opts = []
        orig_copen, orig_spb, orig_rpb = covert.open_connection, covert.send_pb, covert.recv_pb
        try:
            def _open_capture(*_a, **kw):
                seen_opts.append(kw.get('socks_opts'))
                raise OSError('stop')

            covert.open_connection = _open_capture
            cs = covert.CovertSubmitter('127.0.0.1', 8788, False, '127.0.0.1', 9050, 1, 1.0, 1.0)
            cs.proxy_opts.update({'proxy_username': 'shared', 'proxy_password': 'shared'})
            spare = covert.CovertConnection()
            cs.spare_connections.append(spare)
            cs.run_connection(spare, 0.0, 0.0, 1.0)
            self.assertTrue(seen_opts[0]['proxy_username'].startswith('CF') and seen_opts[0]['proxy_username'] == seen_opts[0]['proxy_password'])
            self.assertTrue(spare.dead and spare not in cs.spare_connections)

            sl = covert.CovertSlot(1.0, lock=threading.Lock())
            sl.covconn = SimpleNamespace(connection=SimpleNamespace(close=lambda: None), t_ping=None)
            sl.submsg, sl.t_submit, sl.done = pb.Ping(), 123.0, False
            covert.send_pb = lambda *a, **kw: None
            covert.recv_pb = lambda *a, **kw: (pb.OK(), 'ok')
            sl.submit()
            self.assertTrue(sl.done and sl.t_submit is None)

            # Transport FusionError stays recoverable; pre_submit/guard FusionError & unexpected exceptions become Unrecoverable.
            sl.done = False
            covert.send_pb = _raiser(FusionError('timed out during send'))
            sl.pre_submit = lambda _t=None: (lambda do_send, conn=None: do_send())
            with self.assertRaises(FusionError) as cm_rec:
                sl.submit(100.0)
            self.assertNotIsInstance(cm_rec.exception, covert.Unrecoverable)
            for bad_pre in (
                _raiser(FusionError('BCMR identity')),
                _raiser(RuntimeError('wallet bug')),
                lambda _t=None: _raiser(KeyError('missing_key')),
            ):
                sl.pre_submit = bad_pre
                with self.assertRaises(covert.Unrecoverable):
                    sl.submit(100.0)
        finally:
            covert.open_connection, covert.send_pb, covert.recv_pb = orig_copen, orig_spb, orig_rpb

        # Production Fusion.run_round component & signature dispatch gates (using shared helper):
        # 1) Stalled component/sig slot rejected; 2) Late wallet freeze caught atomically under wallet.lock;
        # 3) wallet.lock held across check_coins + admission + do_send without deadlocking hard Fusion.stop();
        # 4) Pre-write cancellation keeps _signatures_sent == False and drains _sig_inflight == 0;
        # 5) _close_comp_gate() / _close_sig_gate() & hard stop close inflight sockets with 0 bytes transmitted.
        coin_tx = '1a' * 32
        coin_s = f'{coin_tx}:0'
        w_g = _HashableObj(
            lock=threading.RLock(), transactions={coin_tx: SimpleNamespace(inputs=lambda: [], token_datas=lambda: [None])},
            txi={}, txo={coin_tx: {addr1: [(0, 100000, False)]}}, frozen_coins=set(), frozen_addresses=set(),
            _tx_history_generation=1, get_addr_utxo=lambda a: ({coin_s: {'prevout_hash': coin_tx, 'prevout_n': 0}} if a == addr1 else {}),
        )
        with _capture_fusion_gates(pub1, sec1, addr1, w_g, coin_tx) as (fg, fnow, comp_pre, sig_pre):
            # Component & signature lateness bounds:
            fg._comp_gate_open = True
            fnow[0] = 107.0
            with self.assertRaisesRegex(FusionError, 'component submission window missed'):
                comp_pre(105.5)
            fnow[0] = 106.0
            cguard = comp_pre(106.0)
            fg._close_comp_gate()
            with self.assertRaisesRegex(FusionError, 'session ended before component submission'):
                cguard(lambda: None, SimpleNamespace(close=lambda: None))

            fg._sig_gate_open = True
            fnow[0] = 122.5
            with self.assertRaisesRegex(FusionError, 'signature submission window missed'):
                sig_pre(121.0)
            fnow[0] = 121.0
            # Late freeze AFTER pre_submit returned guard -> rejected atomically under wallet.lock!
            guard_f = sig_pre(121.0)
            w_g.frozen_addresses.add(addr1)
            sent_f = []
            with self.assertRaisesRegex(FusionError, 'input address frozen'):
                guard_f(lambda: sent_f.append(1), None)
            self.assertEqual((sent_f, fg._signatures_sent), ([], False))
            w_g.frozen_addresses.clear()

            # Pre-write hard stop after admission increments _sig_inflight aborts BEFORE do_send with _signatures_sent=False!
            guard_pw = sig_pre(121.0)
            orig_cs = Fusion.check_stop.__get__(fg, Fusion)
            fired = [False]
            def _cs_prewrite(running=True):
                if fg._sig_inflight == 1 and not fired[0]:
                    fired[0] = True
                    fg.stop('hard stop pre-write', not_if_running=False)
                orig_cs(running=running)
            fg.check_stop = _cs_prewrite
            sent_pw = []
            with self.assertRaisesRegex(FusionError, 'hard stop pre-write'):
                guard_pw(lambda: sent_pw.append(1), None)
            self.assertEqual((sent_pw, fg._sig_inflight, fg._signatures_sent, fg._close_sig_gate()), ([], 0, False, False))

            # Active do_send holds wallet.lock continuously while hard stop closes transport without deadlocking.
            fg.check_stop = orig_cs
            fg.stopping, fg._sig_gate_open, fg._signatures_sent = False, True, False
            in_send, unblock, frz_start, frz_done, c_closed = (threading.Event() for _ in range(5))

            def _close_fake():
                c_closed.set()
                unblock.set()

            def _run_send():
                in_send.set()
                unblock.wait(3.0)

            def _freeze_addr():
                frz_start.set()
                with w_g.lock:
                    w_g.frozen_addresses.add(addr1)
                frz_done.set()

            stop_ok = threading.Event()

            def _run_stop():
                fg.stop('hard stop lock', not_if_running=False)
                stop_ok.set()

            fake_conn = SimpleNamespace(close=_close_fake)
            guard_lk = sig_pre(121.0)
            t_s = threading.Thread(target=guard_lk, args=(_run_send, fake_conn))
            t_s.start()
            self.assertTrue(in_send.wait(3.0))
            t_f = threading.Thread(target=_freeze_addr)
            t_f.start()
            self.assertTrue(frz_start.wait(3.0))
            self.assertFalse(frz_done.wait(0.05))
            t_st = threading.Thread(target=_run_stop)
            t_st.start()
            self.assertTrue(stop_ok.wait(3.0) and c_closed.is_set())
            t_s.join(3.0)
            t_f.join(3.0)
            t_st.join(3.0)
            self.assertEqual(fg._sig_inflight, 0)

        # Hard stop closes real socketpairs on both sig & comp inflight conns with 0 bytes written.
        f_sk = object.__new__(Fusion)
        for attr, val in (('_sig_gate_lock', threading.Lock()), ('_comp_gate_lock', threading.Lock()),
                          ('_transport_lock', threading.Lock()), ('_stop_lock', threading.RLock()),
                          ('_sig_gate_open', True), ('_comp_gate_open', True), ('_sig_inflight', 1), ('_comp_inflight', 1),
                          ('stopping', False), ('stopping_if_not_running', False), ('stop_reason', 'stopped')):
            setattr(f_sk, attr, val)
        f_sk._sig_gate_cond = threading.Condition(f_sk._sig_gate_lock)
        f_sk._comp_gate_cond = threading.Condition(f_sk._comp_gate_lock)
        s_cli, s_srv = socket.socketpair()
        c_cli, c_srv = socket.socketpair()
        try:
            csig, ccomp = connection.Connection(s_cli, 1.0), connection.Connection(c_cli, 1.0)
            f_sk._sig_inflight_conns = {id(csig): csig}
            f_sk._comp_inflight_conns = {id(ccomp): ccomp}
            f_sk.stop('hard stop sock', not_if_running=False)
            with self.assertRaises(FusionError):
                comms.send_pb(csig, pb.CovertMessage, pb.CovertTransactionSignature(which_input=0, txsignature=b'\x00' * 64), timeout=0.5)
            with self.assertRaises(FusionError):
                comms.send_pb(ccomp, pb.CovertMessage, pb.CovertComponent(round_pubkey=pub1, signature=b'\x00' * 64, component=b'x'), timeout=0.5)
            s_srv.settimeout(0.2)
            c_srv.settimeout(0.2)
            self.assertEqual((s_srv.recv(64), c_srv.recv(64)), (b'', b''))
        finally:
            for sk in (s_cli, s_srv, c_cli, c_srv):
                try:
                    sk.close()
                except Exception:
                    pass

    def test_server_shutdown_draining_and_discovery_lifecycle(self):
        import weakref
        from electroncash.util import InvalidPassword
        from .. import comms, fusion as fusion_mod

        hex_c = token_wallet.category_hex(CATEGORY)
        tier = make_tier()

        # Failed start() rolls back self.server cleanly.
        orig_compat = server.compatibility.check
        server.compatibility.check = lambda: None
        try:
            tf_srv = token_wallet.TokenFusing(SimpleNamespace(config=None))
            mock_net = SimpleNamespace(interface=SimpleNamespace(server='f:50002', server_version='Fulcrum 1.9.0'),
                                       synchronous_get=lambda req, timeout=5: {'cashtokens': True})
            tf_srv.start_server(mock_net, '127.0.0.1', 0, (tier,))
            tf_srv.stop_server()
            orig_st = token_server.TokenFusionServer.start
            token_server.TokenFusionServer.start = _raiser(RuntimeError('boom'))
            try:
                with self.assertRaisesRegex(RuntimeError, 'boom'):
                    tf_srv.start_server(mock_net, '127.0.0.1', 0, (tier,))
                self.assertIsNone(tf_srv.server)
            finally:
                token_server.TokenFusionServer.start = orig_st
        finally:
            server.compatibility.check = orig_compat

        # UPnP pre-start cleanup, error rollback, and no-free-port handling; unique waiting client count & tiers TTL.
        upnp_del = []
        ok_upnp = SimpleNamespace(lanaddr='127.0.0.1', getspecificportmapping=lambda p, pr: None,
                                  addportmapping=lambda *a: True, externalipaddress=lambda: '127.0.0.1',
                                  deleteportmapping=lambda p, pr: upnp_del.append(p))
        gs = comms.GenericServer('127.0.0.1', 0, comms.ClientHandlerThread, upnp=ok_upnp)
        gs.stop('never started')
        self.assertEqual((gs.listensock.fileno(), len(upnp_del)), (-1, 1))
        bad_upnp = SimpleNamespace(**dict(ok_upnp.__dict__, externalipaddress=_raiser(OSError('igd failed'))))
        with self.assertRaisesRegex(OSError, 'igd failed'):
            comms.GenericServer('127.0.0.1', 0, comms.ClientHandlerThread, upnp=bad_upnp)
        self.assertEqual(len(upnp_del), 2)
        full_upnp = SimpleNamespace(**{**ok_upnp.__dict__, 'getspecificportmapping': lambda p, pr: ('busy',)})
        with self.assertRaisesRegex(OSError, 'no free UPnP port'):
            comms.GenericServer('127.0.0.1', 0, comms.ClientHandlerThread, upnp=full_upnp)

        shared_c = object()
        self.assertEqual(token_wallet.waiting_clients_count(SimpleNamespace(waiting_pools={'a': SimpleNamespace(pool={shared_c}, queue=[]), 'b': SimpleNamespace(pool={shared_c}, queue=[])})), 1)
        now_t = [100.0]
        tf_ttl = token_wallet.TokenFusing(SimpleNamespace(config={}))
        tf_ttl.clock = lambda: now_t[0]
        tf_ttl.update_server_tiers(tf_ttl.get_server(), comms.get_current_genesis_hash(), {})
        self.assertEqual(tf_ttl.server_tiers_info()[0], 'ok')
        now_t[0] += token_wallet.SERVER_TIERS_TTL + 1.0
        self.assertEqual(tf_ttl.server_tiers_info()[0], 'stale')

        # Autofuse generation guard & new_password concurrency race.
        w_au = _HashableObj(lock=threading.RLock(), network=object(), _token_fusions=weakref.WeakSet(), _fusions=weakref.WeakSet(),
                            storage=SimpleNamespace(get=lambda k, d=None: [hex_c] if k == token_wallet.CATEGORIES_KEY else d, put=lambda k, v: None),
                            check_password=lambda pw: None, has_password=lambda: True, is_watching_only=lambda: False,
                            is_hardware=lambda: False, can_fully_sign_for_all_addresses=lambda: True)
        tf_au = token_wallet.TokenFusing(_HashableObj(lock=threading.RLock(), config={token_wallet.SERVER_KEY: token_wallet.LOCAL_SERVER}, fusions={}))
        tf_au.enable_autofusing(w_au, 'pw')
        snap_g = tf_au._autofuse_gen[w_au]
        tf_au.disable_autofusing(w_au)
        orig_cf, orig_ct, orig_ft = token_wallet.can_fuse_from, token_wallet.can_fuse_to, fusion_mod.can_fuse_to
        token_wallet.can_fuse_from = token_wallet.can_fuse_to = fusion_mod.can_fuse_to = lambda w: True
        try:
            with self.assertRaisesRegex(RuntimeError, 'autofusing disabled'):
                tf_au.start_fusion(w_au, None, CATEGORY, auto_gen=snap_g, expected_server=tf_au.get_server())
        finally:
            token_wallet.can_fuse_from, token_wallet.can_fuse_to, fusion_mod.can_fuse_to = orig_cf, orig_ct, orig_ft
        def _reenable_fail(_pw):
            with tf_au.plugin.lock:
                tf_au._autofuse_gen[w_au] = 6
                tf_au.autofusing_wallets[w_au] = 'newer'
            raise InvalidPassword()
        w_au.check_password = _reenable_fail
        tf_au.autofusing_wallets[w_au], tf_au._autofuse_gen[w_au] = 'old', 5
        tf_au.new_password(w_au, 'bad')
        self.assertEqual(tf_au.autofusing_wallets.get(w_au), 'newer')

        # Controller stop serialization (_op_lock with broadcast), immediate handler kill, mark_stopping before kill,
        # never charging during operator shutdown, and draining handover (_surviving_handlers) blocking start_server.
        in_bcast, rel_bcast, stop_fin = threading.Event(), threading.Event(), threading.Event()

        def _slow_bcast(_tx, timeout=3):
            in_bcast.set()
            rel_bcast.wait(5)

        def _stop_ctl():
            ctl_b.stop('shutdown')
            stop_fin.set()

        ctl_b = server.FusionController(SimpleNamespace(broadcast_transaction2=_slow_bcast), 10000, [], '127.0.0.1')
        def _do_bcast():
            with ctl_b._op_lock:
                ctl_b._check_stopped()
                ctl_b.network.broadcast_transaction2(None, timeout=3)
        tb = threading.Thread(target=_do_bcast)
        tb.start()
        self.assertTrue(in_bcast.wait(2.0))
        ts = threading.Thread(target=_stop_ctl)
        ts.start()
        self.assertFalse(stop_fin.wait(0.05))
        rel_bcast.set()
        tb.join(2.0)
        ts.join(2.0)
        self.assertTrue(stop_fin.is_set())
        with self.assertRaisesRegex(FusionError, 'server stopped'):
            ctl_b._sleep_until(time.monotonic() + 60.0)

        events = []
        srv_ord = object.__new__(server.FusionServer)
        srv_ord.lock, srv_ord.stopping, srv_ord._listener_cleaned = threading.RLock(), False, True
        srv_ord.listensock = srv_ord.upnp = srv_ord._upnp_mapped_port = None
        srv_ord.is_alive = lambda: False
        srv_ord.spawned_clients = [SimpleNamespace(kill=lambda reason=None, immediate=False: events.append('client.kill'))]
        srv_ord._active_controllers = [SimpleNamespace(mark_stopping=lambda: events.append('ctl.mark'), stop=lambda reason='': events.append('ctl.stop'))]
        srv_ord.stop('op')
        self.assertLess(events.index('ctl.mark'), events.index('client.kill'))
        closed_sk = []
        ch = object.__new__(comms.ClientHandlerThread)
        ch.dead, ch.jobs = False, SimpleNamespace(get_nowait=_raiser(comms.queue.Empty()))
        ch.connection, ch.addjob = SimpleNamespace(close=lambda: closed_sk.append(1)), (lambda *a: True)
        ch.kill('stop', immediate=True)
        self.assertEqual(closed_sk, [1])

        # Operator shutdown aborts check_client_count with 'server stopped'.
        tctl_op = token_server.TokenFusionController(SimpleNamespace(), 10000, [SimpleNamespace(dead=False, ip='1.2.3.5', kill=lambda *a, **kw: None)] * 6,
                                                     '127.0.0.1', token_tier=make_tier(min_token_inputs=16))
        tctl_op.mark_stopping()
        with self.assertRaisesRegex(FusionError, 'server stopped'):
            tctl_op.check_client_count()

        # Surviving covert handler thread outliving covert listener + controller exit stays tracked on
        # FusionServer._surviving_handlers -> stop_server()==False, is_server_draining()==True, start_server() raises!
        h_start, h_rel = threading.Event(), threading.Event()
        class _SlowH(threading.Thread):
            def __init__(self):
                super().__init__(daemon=True)
                self.dead = False
            def kill(self, r=None, immediate=False): self.dead = True
            def run(self):
                h_start.set()
                h_rel.wait(5.0)
        slow_h = _SlowH()
        slow_h.start()
        self.assertTrue(h_start.wait(2.0))
        class _FakeCov(threading.Thread):
            def __init__(self, h):
                super().__init__(daemon=True)
                self.lock, self.spawned_clients, self.host, self.port, self.ssl_context = threading.RLock(), weakref.WeakSet([h]), '127.0.0.1', 12345, None
            def stop(self, r=None): pass
            def run(self): return
        srv_dr = object.__new__(server.FusionServer)
        srv_dr.lock, srv_dr._active_controllers, srv_dr._covert_servers = threading.RLock(), weakref.WeakSet(), weakref.WeakSet()
        srv_dr._surviving_handlers, srv_dr.spawned_clients = set(), weakref.WeakSet()
        srv_dr.is_alive = lambda: False
        srv_dr.join = srv_dr.stop = lambda *a, **kw: None
        cov_dr = _FakeCov(slow_h)
        ctl_dr = object.__new__(server.FusionController)
        ctl_dr._owner_server_ref, ctl_dr._covert_server, ctl_dr._stop_ev = weakref.ref(srv_dr), None, threading.Event()
        ctl_dr.tier, ctl_dr.clients, ctl_dr.announcehost, ctl_dr.print_error = 10000, [], None, lambda *a, **kw: None

        def _new_cov_dr():
            cov_dr.start()
            cov_dr.join(2.0)
            ctl_dr._stop_ev.set()
            return cov_dr

        ctl_dr.new_covert_server = _new_cov_dr
        ctl_dr.run()
        self.assertIn(slow_h, srv_dr._surviving_handlers)
        del ctl_dr, cov_dr
        tf_dr = token_wallet.TokenFusing(SimpleNamespace(config={}, lock=threading.RLock(), fusions={}))
        tf_dr.server = srv_dr
        orig_prune = tf_dr._prune_draining_locked
        tf_dr._prune_draining_locked = lambda join_timeout=0.0: orig_prune(min(join_timeout, 0.05))
        try:
            self.assertFalse(tf_dr.stop_server())
            self.assertTrue(tf_dr.is_server_draining())
            with self.assertRaisesRegex(RuntimeError, 'still shutting down'):
                tf_dr.start_server(object(), '127.0.0.1', 0, ())
        finally:
            h_rel.set()
            slow_h.join(2.0)
        self.assertFalse(tf_dr.is_server_draining())
        self.assertEqual(srv_dr._surviving_handlers, set())

        # Discovery & endpoint-switching lifecycle: failed thread.start rollback, common req_seq ordering,
        # A -> B -> A worker detachment, atomic set_server lock, superseded X -> Y cleanup, newer error precedence.
        cfg_d, held_lock = {}, []
        class _Cfg:
            def get(self, k, d=None): return cfg_d.get(k, d)
            def set_key(self, k, v, save=True):
                held_lock.append(tf_disc._tiers_lock.locked())
                cfg_d[k] = v
        plug_d = SimpleNamespace(config=_Cfg(), lock=threading.RLock(), fusions={})
        tf_disc = token_wallet.TokenFusing(plug_d)
        tf_disc.set_server('127.0.0.1', 8788, False)
        self.assertTrue(held_lock and all(held_lock))

        # Common request generation prevents stale live greeting/error from overwriting newer discovery.
        srv0 = tf_disc.get_server()
        g0 = comms.get_current_genesis_hash()
        old_req = tf_disc.begin_server_request(srv0)
        ver1 = tf_disc.update_server_tiers(srv0, g0, {hex_c: (make_tier(quantum=5000),)})
        self.assertEqual(ver1, tf_disc.tiers_version())
        self.assertIsNone(tf_disc.update_server_tiers(('other', 8788, False), g0, {}))
        self.assertIsNone(tf_disc.update_server_tiers(srv0, g0, {hex_c: (make_tier(quantum=100),)}, req_seq=old_req))
        tf_disc.notify_server_status(False, ('Error', 'stale disconnect'), server=srv0, req_seq=old_req)
        self.assertTrue(tf_disc.server_status[0])
        self.assertEqual(tf_disc.server_tiers_info()[1][hex_c][0].quantum, 5000)

        # Failed thread.start rolls back _tiers_fetching and records error; A -> B -> A detaches stale worker;
        # newer discovery error clears older failed _server_status.
        orig_ts, orig_fetch = threading.Thread.start, token_client.fetch_server_tiers
        cb_err = []
        threading.Thread.start = _raiser(RuntimeError('thread limit'))
        try:
            self.assertFalse(tf_disc.fetch_server_tiers(force=True, on_done=lambda: cb_err.append(1)))
            self.assertEqual((tf_disc._tiers_fetching, cb_err, tf_disc.server_tiers_info()[0]), (None, [1], 'error'))
        finally:
            threading.Thread.start = orig_ts

        old_st, old_rel, calls_f, done_new = threading.Event(), threading.Event(), [], threading.Event()
        def _fetch_aba(host, port, **kw):
            idx = len(calls_f)
            calls_f.append((host, port))
            if idx == 0:
                old_st.set()
                old_rel.wait(5.0)
                return ({hex_c: (make_tier(quantum=100),)}, (23, 1000, 12, 300000, (10000,)))
            return ({hex_c: (make_tier(quantum=777),)}, (23, 1000, 12, 300000, (10000,)))
        token_client.fetch_server_tiers = _fetch_aba
        try:
            self.assertTrue(tf_disc.fetch_server_tiers(force=True))
            self.assertTrue(old_st.wait(2.0))
            tf_disc.set_server('127.0.0.1', 8789, False)
            tf_disc.set_server('127.0.0.1', 8788, False)
            self.assertTrue(tf_disc.fetch_server_tiers(force=True, on_done=done_new.set))
            self.assertTrue(done_new.wait(2.0))
            old_rel.set()
            self.assertEqual(tf_disc.server_tiers_info()[1][hex_c][0].quantum, 777)

            # Newer discovery error clears older failed _server_status.
            tf_disc.notify_server_status(False, ('Failed', 'Connection refused'), server=('127.0.0.1', 8788, False))
            done_e = threading.Event()
            token_client.fetch_server_tiers = _raiser(FusionError('bad config: feerate'))
            self.assertTrue(tf_disc.fetch_server_tiers(force=True, on_done=done_e.set))
            self.assertTrue(done_e.wait(2.0))
            self.assertEqual(tf_disc.server_status, (True, ('Ok', '')))
            self.assertIn('bad config: feerate', tf_disc.server_tiers_info()[2])
        finally:
            old_rel.set()
            token_client.fetch_server_tiers = orig_fetch

        # Superseded server-change cleanup (X -> Y paused while Y -> Z completes) must not stop Z's active fusion.
        tf_disc.set_server('x.example', 8788, False)
        with tf_disc._tiers_lock:
            token_wallet.set_server(plug_d.config, 'y.example', 8788, False)
            state_y = tf_disc._reset_server_state_locked()
        tf_disc.set_server('z.example', 8788, False)
        f_z = object.__new__(token_client.TokenFusion)
        f_z.target_wallet, f_z.server_host, f_z.server_port, f_z.server_ssl = object(), 'z.example', 8788, False
        stopped_z = []
        f_z.stop = lambda r='stopped', not_if_running=False: stopped_z.append((r, not_if_running))
        with plug_d.lock:
            plug_d.fusions[f_z] = time.time()
        tf_disc._finish_server_changed(new_server=state_y[0], new_tiers_ver=state_y[1], server_change_seq=state_y[2])
        self.assertEqual(stopped_z, [])

    def test_diagnostics_cooldown_reset_and_coin_preparation(self):
        import os
        import tempfile
        from electroncash import keystore, storage, wallet as ec_wallet
        from electroncash.simple_config import SimpleConfig
        from electroncash.transaction import Transaction

        hex_c = token_wallet.category_hex(CATEGORY)
        bch_tiers, srv = token_server.TOKEN_BCH_TIERS, ('127.0.0.1', 8788, False)
        tiers_pusd = tuple(make_tier(quantum=q) for q in (10, 100, 1000, 10000, 100000))
        t_dict, pub0, pub1 = {t.quantum: t for t in tiers_pusd}, gen_keypair()[2], gen_keypair()[2]
        for bch_pub, bch_val, expected in ((pub0, 2_303_004_112, False), (pub1, 614_152, True)):
            self.assertEqual(token_client.is_token_coins_structurally_feasible(
                CATEGORY, {('a1' * 32, 0): (pub0, 657), ('b1' * 32, 0): (bch_pub, bch_val)},
                {('a1' * 32, 0): 2500}, t_dict, available_tiers=bch_tiers, num_components=23,
                component_feerate=1000, min_excess_fee=12, max_excess_fee=300_000, practical=True,
            ), expected)

        tx_seq, ks_dump = [0], keystore.from_seed(
            'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', '', False).dump()
        def _fund(w, addr, sats, amt=0, height=899990, cat=CATEGORY):
            tx_seq[0] += 1
            tx = Transaction(Transaction.from_io(
                [{'type': 'p2pkh', 'prevout_hash': f'{tx_seq[0]:064x}', 'prevout_n': 0, 'sequence': 0xffffffff, 'scriptSig': '00'}],
                [(0, addr, sats)], token_datas=[tt.fungible(cat, amt) if amt else None]).serialize())
            w.receive_tx_callback(tx.txid(), tx, height)
            w._history.setdefault(addr, []).append((tx.txid(), height))
            if height > 0:
                w.verified_tx[tx.txid()] = (height, 1700000000 + tx_seq[0], 0)

        def _make_wallet(tmp_dir, name, spec):
            st = storage.WalletStorage(os.path.join(tmp_dir, name))
            st.put('keystore', ks_dump)
            st.put('wallet_type', 'standard')
            w = ec_wallet.Standard_Wallet(st)
            w.synchronize()
            w.network = SimpleNamespace(get_local_height=lambda: 900000, is_connected=lambda: True,
                                        callback_listener_count=lambda *a: 0, suggest_locktime=lambda: 0)
            w.up_to_date = True
            addrs = w.get_receiving_addresses()
            for item in spec:
                _fund(w, addrs[item[0]], item[1], item[2], item[3] if len(item) > 3 else 899990, item[4] if len(item) > 4 else CATEGORY)
            return w

        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg = SimpleConfig({'electron_cash_path': tmp_dir})
            plug = SimpleNamespace(lock=threading.RLock(), fusions={}, config=cfg,
                                   is_fuz_coin=lambda *a, **kw: False, is_fuz_address=lambda *a, **kw: False,
                                   get_coin_fuz_count=lambda *a, **kw: 0, update_coins_ui=lambda w: None)
            tf = token_wallet.TokenFusing(plug)
            tf.set_server(*srv)
            tf.update_server_tiers(srv, token_wallet.get_current_genesis_hash(), {hex_c: tiers_pusd},
                                   params_key=(23, 1000, 12, 300_000, bch_tiers))

            cases = [
                ('w1', [(0, 657, 2500), (0, 2_303_004_112, 0)], 'separate_colocated', 2500, False, None),
                ('w2', [(0, 657, 2500), (1, 1_500_000_000, 0)], 'split_bch', 0, False, None),
                ('w3', [(0, 5000, 2500), (1, 200_000, 0)], 'normalize_tokens', 2500, False, 200_000),
                ('w4', [(0, 1000, 12_000_000), (1, 200_000, 0)], 'split_tokens', 12_000_000, False, None),
                ('w5', [(0, 800, 500), (0, 800, 600), (0, 800, 700), (1, 200_000, 0)], 'consolidate_tokens', 1800, False, None),
                ('w6', [(0, 800, 2500)] + [(i + 1, 10_000, 0) for i in range(16)], 'consolidate_bch', 0, False, None),
                ('w7', [(0, 800, 2500), (1, 50_000_000, 0)], 'optimize_bch', 0, True, None),
                ('w8', [(0, 657, 2500), (1, 614_152, 0), (0, 1000, 50, 899990, OTHER_CATEGORY)], 'separate_blocked', 2500, False, 1000),
                ('w9', [(0, 657, 2500), (1, 614_152, 0, 0), (0, 40_000_000, 0, 0)], 'separate_blocked', 2500, True, 40_000_000),
                ('w10', [(0, 5000, 2500, 0)], 'normalize_tokens', 2500, True, None),
                ('w11', [(0, 657, 2500), (1, 1_500_000_000, 0, 0)], 'split_bch', 0, True, 657),
            ]
            wallets = {}
            for name, spec, kind, tok_sum, opt, no_val in cases:
                w = wallets[name] = _make_wallet(tmp_dir, name, spec)
                tf.add_wallet(w, None)
                token_wallet.set_categories(w, [hex_c])
                if opt:
                    self.assertIsNone(tf.plan_coin_preparation(w, include_optional=False))
                plan = tf.plan_coin_preparation(w, include_optional=opt)
                self.assertEqual((plan.kind, plan.required), (kind, not opt))
                tx = token_wallet.build_coin_preparation_tx(w, cfg, plan)
                self.assertEqual(sum(td.amount for td in tx.token_datas() if td is not None), tok_sum)
                self.assertTrue(all(w.is_mine(a) for _t, a, _v in tx.outputs()) and tx.get_fee() > 0)
                if no_val is not None:
                    self.assertNotIn(no_val, [inp['value'] for inp in tx.inputs()])
                if kind == 'separate_colocated':
                    self.assertIn('Freeze Coin', plan.summary)
                elif kind == 'split_tokens':
                    self.assertTrue(all(td.amount <= 7_500_000 for td in tx.token_datas() if td is not None))

            # Global confirmed_only=True disables 0-conf preparation fail-closed.
            cfg.set_key('confirmed_only', True, save=False)
            try:
                self.assertIsNone(tf.plan_coin_preparation(wallets['w11'], include_optional=True))
                with self.assertRaisesRegex(ValueError, 'no longer spendable'):
                    token_wallet.build_coin_preparation_tx(wallets['w11'], cfg, plan)
            finally:
                cfg.set_key('confirmed_only', False, save=False)

            # Depth-0 unplannable co-located 23.03 BCH + 10 external BCH coins skips 23.03 BCH,
            # passes coin safety revalidation, and still rejects any newly arrived coin; without external BCH it diagnoses 23.03 BCH.
            w_ext = _make_wallet(tmp_dir, 'w_ext', [(0, 657, 2500), (0, 2_303_004_112, 0)]
                                 + [(i + 1, 614_152 + i * 1_000_000, 0) for i in range(10)])
            tf.add_wallet(w_ext, None)
            token_wallet.set_categories(w_ext, [hex_c])
            self.assertEqual(tf.bch_funding_status(
                w_ext, tf.unfused_token_coins(w_ext, CATEGORY), token_tiers=t_dict,
                max_components=23, server_params=(bch_tiers, 1000, 12, 300_000)), (True, 0, ''))
            picked_ext, f_ext = [], object.__new__(token_client.TokenFusion)
            f_ext.__dict__.update(category=CATEGORY, num_components=23, component_feerate=1000, min_excess_fee=12,
                                  max_excess_fee=300_000, available_tiers=bch_tiers, _tiers_ver_at_greet=tf.tiers_version(),
                                  source_wallet_info={}, token_amounts={}, print_error=lambda *a: None)
            f_ext.add_coins_from_wallet = lambda w, pw, cs: (
                picked_ext.extend(cs),
                f_ext.token_amounts.update(((c['prevout_hash'], c['prevout_n']), c['token_data'].amount) for c in cs if c.get('token_data')),
                f_ext.source_wallet_info.__setitem__(w, ({f"{c['prevout_hash']}:{c['prevout_n']}" for c in cs}, set(), set())),
            )
            tf.chooser(w_ext, None, CATEGORY)(f_ext, t_dict)
            self.assertNotIn(2_303_004_112, [c['value'] for c in picked_ext])
            self.assertEqual(len(f_ext._selection_provenance['allowed_coloc_bch']), 1)
            f_ext._check_extra_coins_locked(w_ext, f_ext.source_wallet_info[w_ext][0], set())
            _fund(w_ext, w_ext.get_receiving_addresses()[0], 1000)
            with self.assertRaisesRegex(FusionError, 'new co-located coin'):
                f_ext._check_extra_coins_locked(w_ext, f_ext.source_wallet_info[w_ext][0], set())
            with self.assertRaisesRegex(FusionError, r'No outputs available.*23\.03004112 BCH'):
                tf.chooser(wallets['w1'], None, CATEGORY)(f_ext, t_dict)

            # Cooldown reset on coin change (after AUTO_COIN_CHANGE_FLOOR) and on enable_autofusing.
            w7, now, started = wallets['w7'], [1000.0], []
            tf.clock, orig_start = (lambda: now[0]), tf.start_fusion
            tf.enable_autofusing(w7, None)
            tf.start_fusion = lambda wal, pw, cat, **kw: started.append(cat)
            try:
                tf.run()
                now[0] += token_wallet.AUTO_COIN_CHANGE_FLOOR + 5.0
                tf.run()
                self.assertEqual(len(started), 1)
                _fund(w7, w7.get_receiving_addresses()[10], 300_000, height=899995)
                tf.run()
                tf.enable_autofusing(w7, None)
                tf.run()
                self.assertEqual(len(started), 3)
            finally:
                tf.start_fusion = orig_start


if __name__ == '__main__':
    unittest.main()
