#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Scripted peers, shared component builders, and fake Electrum chain for fusion tests."""

import random
import secrets
import socket
import threading
import time
import unittest
from collections import defaultdict
from functools import partial
from unittest import mock

from electroncash import schnorr, token
from electroncash.address import Address, hash160
from electroncash.util import Handlers, ServerError

from electroncash_plugins.fusion import compatibility
from electroncash_plugins.fusion import encrypt
from electroncash_plugins.fusion import fusion as client
from electroncash_plugins.fusion import fusion_pb2 as pb
from electroncash_plugins.fusion import fusion_token_pb2 as token_pb
from electroncash_plugins.fusion import server
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion.comms import get_current_genesis_hash, send_pb, recv_pb
from electroncash_plugins.fusion.connection import Connection, open_connection
from electroncash_plugins.fusion.util import (FusionError, calc_round_hash, component_fee, gen_keypair, rand_position, sha256,
                    size_of_output, tx_from_components)
from electroncash_plugins.fusion.validation import ValidationError, validate_proof_internal

FEERATE = server.Params.component_feerate
NUM = 5                         # components per alpha13 scripted player
EXCESS = server.Params.min_excess_fee
INPUT_VALUE = 100000

TOKEN_NUM = 7                   # components per scripted token player
TOKEN_EXCESS = 12
PLAIN_VALUE = 60000
Q = 10**9
CATEGORY = sha256(b'cashtokenfusion server test category')
OTHER_CATEGORY = sha256(b'another category altogether')
_PRIV, _PUB_U, PUBKEY = gen_keypair()
P2PKH = Address.from_P2PKH_hash(hash160(PUBKEY)).to_script()


def token_tier(category=CATEGORY, quantum=Q, **changes):
    fields = dict(category=category, quantum=quantum, max_units=100, output_value=1000, min_token_inputs=6,
                  min_fused_outputs=12, min_input_value=650, max_input_value=1500)
    fields.update(changes)
    return token_pb.TokenTier(**fields)


TOKEN_TIER = token_tier()
TOKEN_TIER_A = TOKEN_TIER
TOKEN_TIER_B = token_tier(CATEGORY, 5 * Q)
TOKEN_TIER_C = token_tier(OTHER_CATEGORY, 100)
TOKEN_TIERS = (TOKEN_TIER_A, TOKEN_TIER_B, TOKEN_TIER_C)
# Six honest members' holdings: (tokens, sats)
TOKEN_HOLDINGS = ((5 * Q + 3, 651), (8 * Q, 675), (2 * Q + 77, 700), (12 * Q, 1000), (3 * Q, 1500), (7 * Q + 1, 650))


def unpack_contrib(total):
    """Split a packed contribution into (bch, token) parts."""
    tok = (total + (1 << (tt.TOKEN_SHIFT - 1))) >> tt.TOKEN_SHIFT
    return total - (tok << tt.TOKEN_SHIFT), tok


def token_input(n, amount=Q, sats=1000, category=CATEGORY, pubkey=PUBKEY):
    comp = token_pb.Component(salt_commitment=sha256(b'input %d' % n))
    comp.input.prev_txid, comp.input.prev_index = sha256(b'coin %d' % n), n
    comp.input.pubkey, comp.input.amount = pubkey, sats
    if amount:
        comp.input.token.category, comp.input.token.amount = category, amount
    return comp.SerializeToString()


def token_output(n, amount=Q, sats=1000, category=CATEGORY, script=P2PKH):
    comp = token_pb.Component(salt_commitment=sha256(b'output %d' % n))
    comp.output.scriptpubkey, comp.output.amount = script, sats
    if amount:
        comp.output.token.category, comp.output.token.amount = category, amount
    return comp.SerializeToString()


def plain_output(n, sats=20000, script=P2PKH):
    return token_output(n, amount=0, sats=sats, script=script)


def covert_component(blob, round_priv, **fields):
    return pb.CovertComponent(signature=schnorr.sign(round_priv, sha256(blob)), component=blob, **fields)


class Case(unittest.TestCase):
    def patch(self, target, name, value):
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def queue_main_thread_calls(self):
        """Collect wallet label updates until the headless test joins the clients."""
        calls = []
        self.patch(Handlers, 'do_in_main_thread', lambda f, *a, **kw: calls.append(partial(f, *a, **kw)))
        return calls

    def wait_until(self, condition, what, seconds=20):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.05)

    def without_native_library(self):
        try:
            compatibility.check()
        except RuntimeError:
            self.patch(compatibility, 'check', lambda: None)

    def assert_closed(self, sock, timeout=2.0):
        sock.settimeout(timeout)
        try:
            data = sock.recv(1)
        except (ConnectionResetError, BrokenPipeError):
            data = b''
        self.assertEqual(data, b'')


class Player(threading.Thread):
    """Scripted alpha13 fusion client: 1 input, 2 outputs, rest blanks.

    `fault='withhold'` omits one input component and leaves when missing.
    """

    def __init__(self, name, sock, fault=None):
        super().__init__(name=name, daemon=True)
        self.conn = Connection(sock, 15)
        self.fault = fault
        self.keys = {}
        self.rounds = []
        self.server_error = None
        self.outcome = None
        self.excess = EXCESS

    def run(self):
        try:
            begin = self.wait_for_begin()
            self.covert_address = (begin.covert_domain.decode('ascii'), begin.covert_port)
            while not self.play_round():
                pass
            self.outcome = 'fused'
        except FusionError as e:
            self.outcome = 'left: ' + str(e)
        finally:
            self.conn.close()

    def wait_for_begin(self):
        return self.recv('fusionbegin', timeout=20)

    def recv(self, *names, timeout):
        msg, mtype = recv_pb(self.conn, pb.ServerMessage, *names, 'error', timeout=timeout)
        if mtype == 'error':
            self.server_error = msg.message
            raise FusionError('server said: ' + msg.message)
        return msg

    def send(self, msg):
        send_pb(self.conn, pb.ClientMessage, msg, timeout=10)

    def covert_submit(self, msg):
        conn = open_connection(*self.covert_address, conn_timeout=5, default_timeout=10)
        try:
            send_pb(conn, pb.CovertMessage, msg)
            reply, mtype = recv_pb(conn, pb.CovertResponse, 'ok', 'error', timeout=10)
            return None if mtype == 'ok' else reply.message
        finally:
            conn.close()

    def new_key(self):
        priv, _pub_u, pub_c = gen_keypair()
        self.keys[pub_c] = priv
        return pub_c

    def _make_components(self):
        inputs = [((secrets.token_bytes(32).hex(), 1), (self.new_key(), INPUT_VALUE))]
        spendable = INPUT_VALUE - 141 - 2 * 34 - self.excess
        outputs = [(20000, Address.from_P2PKH_hash(hash160(self.new_key()))),
                   (spendable - 20000, Address.from_P2PKH_hash(hash160(self.new_key())))]
        return client.gen_components(NUM - 3, inputs, outputs, FEERATE)

    def _pre_sign(self, all_components, components, all_commitments, obs):
        if self.fault == 'withhold' and any(c not in all_components for c in components):
            raise FusionError('One or more of my components missing.')

    def session_hash(self, start, all_commitments, all_components, share):
        return share.session_hash

    def _tx_and_sighash(self, all_components, session_hash):
        tx, _idx = tx_from_components(all_components, session_hash)
        return tx, lambda i: sha256(sha256(bytes.fromhex(tx.serialize_preimage(i, 0x41, use_cache=True))))

    def _check_blame_proof(self, proofblob, commitment, all_components, bad_components, duplicate_outpoints):
        try:
            validate_proof_internal(proofblob, commitment, all_components, bad_components, FEERATE)
        except ValidationError as e:
            return e.args[0], False
        return None

    def play_round(self):
        """Return True when the fusion completed."""
        start = self.recv('startround', timeout=60)
        obs = dict(covert_errors=[], blames=[])
        self.rounds.append(obs)
        round_pubkey = start.round_pubkey

        (commitments, _slots, components, proofs, privkeys), amount, nonce = self._make_components()
        assert amount == self.excess
        requests = [schnorr.BlindSignatureRequest(round_pubkey, R, sha256(m))
                    for R, m in zip(start.blind_nonce_points, components)]
        random_number = secrets.token_bytes(32)
        self.send(pb.PlayerCommit(initial_commitments=commitments, excess_fee=self.excess, pedersen_total_nonce=nonce,
                                  random_number_commitment=sha256(random_number),
                                  blind_sig_requests=[r.get_request() for r in requests]))
        scalars = self.recv('blindsigresponses', timeout=20).scalars
        signatures = [r.finalize(s, check=True) for r, s in zip(requests, scalars)]

        withheld = (next(c for c in components if pb.Component.FromString(c).WhichOneof('component') == 'input')
                    if self.fault == 'withhold' else None)
        for comp, sig in zip(components, signatures):
            if comp == withheld:
                continue
            error = self.covert_submit(pb.CovertComponent(round_pubkey=round_pubkey, signature=sig, component=comp))
            if error is not None:
                obs['covert_errors'].append(error)

        all_commitments = tuple(self.recv('allcommitments', timeout=30).initial_commitments)
        share = self.recv('sharecovertcomponents', timeout=30)
        all_components = tuple(share.components)
        obs.update(commitments=len(all_commitments), components=len(all_components),
                   skip_signatures=bool(share.skip_signatures))
        session_hash = self.session_hash(start, all_commitments, all_components, share)

        bad_components = set()
        if not share.skip_signatures:
            self._pre_sign(all_components, components, all_commitments, obs)
            tx, sighash_fn = self._tx_and_sighash(all_components, session_hash)
            for i, inp in enumerate(tx.inputs()):
                pubkey = bytes.fromhex(inp['pubkeys'][0])
                if pubkey in self.keys:
                    sig = schnorr.sign(self.keys[pubkey], sighash_fn(i))
                    self.covert_submit(pb.CovertTransactionSignature(round_pubkey=round_pubkey, txsignature=sig,
                                                                     which_input=i))
            result = self.recv('fusionresult', timeout=40)
            obs['ok'] = result.ok
            if result.ok:
                return True
            bad_components = set(result.bad_components)
        elif self.fault == 'withhold' and any(c not in all_components for c in components):
            raise FusionError('One or more of my components missing.')

        # Blame phase: send encrypted proofs to randomly selected other players
        mine = [all_commitments.index(c) for c in commitments]
        others = [i for i in range(len(all_commitments)) if i not in mine]
        encrypted = []
        for i, proof in enumerate(proofs):
            destination = pb.InitialCommitment.FromString(
                all_commitments[others[rand_position(random_number, len(others), i)]])
            try:
                proof.component_idx = all_components.index(components[i])
            except ValueError:
                proof.component_idx = 0
            encrypted.append(encrypt.encrypt(proof.SerializeToString(), destination.communication_key,
                                             pad_to_length=80))
        self.send(pb.MyProofsList(encrypted_proofs=encrypted, random_number=random_number))

        duplicate_outpoints = tt.find_duplicate_input_outpoints(all_components)
        blames = []
        for i, relayed in enumerate(self.recv('theirproofslist', timeout=30).proofs):
            commitment = pb.InitialCommitment.FromString(all_commitments[relayed.src_commitment_idx])
            proofblob, session_key = encrypt.decrypt(relayed.encrypted_proof, privkeys[relayed.dst_key_idx])
            verdict = self._check_blame_proof(proofblob, commitment, all_components, bad_components, duplicate_outpoints)
            if verdict is not None:
                reason, need_lookup = verdict
                blames.append(pb.Blames.BlameProof(which_proof=i, session_key=session_key, blame_reason=reason,
                                                   need_lookup_blockchain=need_lookup))
        obs['blames'] = [b.blame_reason for b in blames]
        self.send(pb.Blames(blames=blames))
        self.recv('restartround', timeout=60)
        return False


class FakeNetwork:
    def __init__(self):
        self.broadcast = []
        self.interface = type('Iface', (), {'_cashtokens_supported': True})()

    def broadcast_transaction2(self, tx, timeout=None):
        self.broadcast.append(tx)
        return True, tx.txid()


class Chain:
    """Fake Electrum network enforcing Fulcrum 1.4 token filtering and exact input sats/tokens."""

    def __init__(self):
        self.lock = threading.Lock()
        self.utxos = defaultdict(list)
        self.coins = {}
        self.broadcast = []
        self.rejected = []
        self.interface = type('Iface', (), {'_cashtokens_supported': True})()

    def add_coin(self, pubkey, txid, n, sats, token_amount=0, category=CATEGORY):
        item = {"height": 100, "tx_hash": txid, "tx_pos": n, "value": sats}
        if token_amount:
            item["token_data"] = {"amount": str(token_amount), "category": category[::-1].hex()}
        with self.lock:
            self.utxos[Address.from_pubkey(pubkey).to_scripthash_hex()].append(item)
            self.coins[(txid, n)] = (sats, token_amount)

    def synchronous_get(self, request, timeout=None):
        method, params = request
        assert method == 'blockchain.scripthash.listunspent'
        with self.lock:
            items = list(self.utxos.get(params[0], []))
        if len(params) < 2 or params[1] == 'exclude_tokens':
            items = [u for u in items if 'token_data' not in u]
        return items

    def broadcast_transaction2(self, tx, timeout=None):
        for inp in tx.inputs():
            sats, token_amount = self.coins[(inp['prevout_hash'], inp['prevout_n'])]
            claimed = inp['token_data'].amount if inp['token_data'] is not None else 0
            if inp['value'] != sats or claimed != token_amount:
                self.rejected.append(tx)
                raise ServerError('the transaction was rejected', 'mandatory-script-verify-flag-failed')
        self.broadcast.append(tx)
        return True, tx.txid()


class TokenPlayer(Player):
    """Scripted CashTokenFusion peer with configurable fault modes ('low sats', 'false amount', 'dup_self')."""

    def __init__(self, name, sock, chain, token_amount, token_sats, fault=None, token_tier=TOKEN_TIER,
                 category=CATEGORY, extra_coins=()):
        super().__init__(name, sock, fault)
        self.chain = chain
        self.token_tier = token_tier
        self.num_components = TOKEN_NUM
        self.excess = TOKEN_EXCESS
        self.rng = random.Random(name)
        self.coins = []
        self.token_coin = None
        if token_amount:
            self.token_claim = token_amount + Q if fault == 'false amount' else token_amount
            self.token_coin = ((secrets.token_bytes(32).hex(), 1), (self.new_key(), token_sats, self.token_claim))
            chain.add_coin(self.token_coin[1][0], *self.token_coin[0], token_sats, token_amount, category)
            self.coins.append(self.token_coin)
        for n in range(1 if token_amount else 2):
            plain_coin = ((secrets.token_bytes(32).hex(), n), (self.new_key(), PLAIN_VALUE, 0))
            chain.add_coin(plain_coin[1][0], *plain_coin[0], PLAIN_VALUE)
            self.coins.append(plain_coin)
        if extra_coins:
            self.coins.extend(extra_coins)
        if fault == 'dup_self':
            self.coins.append(self.coins[-1])

    def new_address(self):
        return Address.from_P2PKH_hash(hash160(self.new_key()))

    def build(self):
        inputs = list(self.coins)
        outputs = []
        if self.token_coin is not None:
            fused, remainders = tt.split_token_amounts([self.token_claim], self.token_tier, self.rng, max_outputs=2)
            outputs = [(self.token_tier.output_value, self.new_address(), amount) for amount in fused + remainders]
        outputs.append((20000, self.new_address(), 0))
        left = sum(sats for _, (_pub, sats, _tok) in inputs) - 141 * len(inputs) - self.excess - 34
        for sats, addr, tok in outputs:
            script = addr.to_script()
            full = token.wrap_spk(tt.fungible(self.token_tier.category, tok), script) if tok else script
            left -= sats + component_fee(size_of_output(full), FEERATE)
        outputs.append((left, self.new_address(), 0))
        return inputs, outputs

    def _make_components(self):
        inputs, outputs = self.build()
        return tt.gen_components(
            self.num_components - len(inputs) - len(outputs), inputs, outputs, FEERATE, self.token_tier)

    def _pre_sign(self, all_components, components, all_commitments, obs):
        obs['summary'] = tt.check_before_signing(all_components, components, self.token_tier, len(all_commitments))

    def _tx_and_sighash(self, all_components, session_hash):
        tx, _idx = tt.tx_from_components(all_components, session_hash, self.token_tier)
        return tx, lambda i: tt.tx_sighash(tx, i, self.token_tier)

    def _check_blame_proof(self, proofblob, commitment, all_components, bad_components, duplicate_outpoints):
        try:
            inpcomp = tt.validate_proof_internal(proofblob, commitment, all_components, bad_components, FEERATE,
                                                 self.token_tier)
        except ValidationError as e:
            return e.args[0], False
        if inpcomp is not None:
            if (inpcomp.prev_txid, inpcomp.prev_index) in duplicate_outpoints:
                return 'duplicate input outpoint', True
            try:
                tt.check_input_electrumx(self.chain, inpcomp)
            except ValidationError as e:
                return 'input does not match blockchain: ' + e.args[0], True
        return None


class TokenMember(TokenPlayer):
    """Scripted CashTokenFusion client completing ClientHello/JoinPools/FusionBegin."""

    def __init__(self, name, port, chain, token_amount=0, token_sats=1000, fault=None, category=None, quanta=(),
                 tiers=(10000,), version=tt.VERSION, extra_coins=()):
        sock = socket.create_connection(('127.0.0.1', port), timeout=10)
        super().__init__(name, sock, chain, token_amount, token_sats, fault, token_tier=None,
                         category=CATEGORY if category is None else category, extra_coins=extra_coins)
        self.version, self.category, self.quanta, self.tiers = version, category, quanta, tiers
        self.hello = self.begin = self.last_hash = None
        self.statuses = []

    def stop(self):
        self.conn.close()

    def recv(self, *names, timeout):
        msg, mtype = recv_pb(self.conn, token_pb.ServerMessage, *names, 'error', timeout=timeout)
        if mtype == 'error':
            self.server_error = msg.message
            raise FusionError('server said: ' + msg.message)
        return msg

    def send_token_message(self, **message):
        self.conn.send_message(token_pb.ClientMessage(**message).SerializeToString(), timeout=10)

    def wait_for_begin(self):
        self.send_token_message(clienthello=token_pb.ClientHello(version=self.version,
                                                                 genesis_hash=get_current_genesis_hash()))
        self.hello = self.recv('serverhello', timeout=10)
        for announced in self.hello.token_tiers:
            tt.check_token_tier(announced)
        self.num_components, self.excess = self.hello.num_components, self.hello.min_excess_fee
        if self.fault == 'cheap':
            self.excess -= 1
        self.send_token_message(joinpools=token_pb.JoinPools(
            tiers=self.tiers, token_tier_quanta=self.quanta, token_tier_category=self.category))
        while True:
            msg, mtype = recv_pb(self.conn, token_pb.ServerMessage, 'tierstatusupdate', 'fusionbegin', 'error',
                                 timeout=30)
            if mtype == 'error':
                self.server_error = msg.message
                raise FusionError('server said: ' + msg.message)
            if mtype == 'fusionbegin':
                break
            self.statuses.append(msg)
            if self.fault == 'leave pool':
                raise FusionError('left the waiting pool')
        self.begin = msg
        if msg.HasField('token_tier'):
            self.token_tier = msg.token_tier
            tt.check_token_tier(self.token_tier)
        self.last_hash = tt.calc_initial_hash(self.version, msg.tier, msg.covert_domain, msg.covert_port,
                                              msg.covert_ssl, msg.server_time, self.token_tier)
        return msg

    def session_hash(self, start, all_commitments, all_components, share):
        self.last_hash = calc_round_hash(self.last_hash, start.round_pubkey, start.server_time, all_commitments,
                                         all_components)
        if share.HasField('session_hash') and share.session_hash != self.last_hash:
            raise FusionError('the session hash is not the one I work out')
        return self.last_hash
