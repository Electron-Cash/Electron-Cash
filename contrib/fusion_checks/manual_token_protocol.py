#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Tests for CashTokenFusion protocol rules (token_protocol.py) and wire format (fusion_token.proto)."""

import itertools
import random
import socket
import unittest
from unittest import mock

from electroncash import schnorr, token
from electroncash import wallet as ecwallet
from electroncash.address import Address, hash160
from electroncash.transaction import Transaction, TYPE_ADDRESS

from electroncash_plugins.fusion import fusion_token_pb2 as pb
from electroncash_plugins.fusion import fusion_pb2 as old_pb
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion import util, validation
from electroncash_plugins.fusion.connection import BadFrameError, Connection
from electroncash_plugins.fusion.protocol import Protocol
from electroncash_plugins.fusion.util import FusionError, dust_limit, gen_keypair, sha256, size_of_output
from electroncash_plugins.fusion.validation import ValidationError
from .scripted import CATEGORY, OTHER_CATEGORY, Q, token_tier as make_token_tier, unpack_contrib

FEERATE = 1000
ROUND_PRIV, _ROUND_PUB_U, ROUND_PUB = gen_keypair()
KEYS = [gen_keypair() for _ in range(4)]
PUBKEY = KEYS[0][2]
PUBKEY_UNCOMPRESSED = KEYS[1][1]
P2PKH = Address.from_P2PKH_hash(hash160(PUBKEY)).to_script()
P2SH = Address.from_P2SH_hash(bytes(range(20))).to_script()
P2SH32 = Address.from_P2SH_hash(bytes(range(32))).to_script()
SALT_COMMITMENT = sha256(b'salt')

# Real Fulcrum 2.1.4 listunspent(..., "include_tokens") samples (mainnet).
LIVE_ITEM = {"height": 978789,
             "token_data": {"amount": "4906478569",
                            "category": "29972959d6f0dc766cdcb81bfaf8171c5605a64dd0a81fa46080f84ac87c9bef"},
             "tx_hash": "00000000000bbbd36ec7ffb8989d972ddb5b788e102f91d9a0f02da9e0ea5b02",
             "tx_pos": 1, "value": 700}
LIVE_CATEGORY = bytes.fromhex(LIVE_ITEM['token_data']['category'])[::-1]
LIVE_NFT_ITEM = {"height": 978865,
                 "token_data": {"amount": "596412240000000",
                                "category": "821f86ed21c38043500d7364fa73108cce8990baf95c4a0925fc44abfc27f8c7",
                                "nft": {"capability": "mutable", "commitment": "04aeef0e0094e9000000000000000000"}},
                 "tx_hash": "0dc5ab2ffe86b986132ac08ef9acc08249a65f84dc2ce0bc0bb5145c1810dd86",
                 "tx_pos": 1, "value": 1800}
LIVE_NFT_ONLY_ITEM = {"height": 978860,
                      "token_data": {"amount": "0",
                                     "category": "7708645a7f30e97003573d9322202960a560a87527bef3666a30044a0dfdfa81",
                                     "nft": {"capability": "minting",
                                             "commitment": "140000005bde1c0100001f12ef0000006f4031cc03"}},
                      "tx_hash": "6a5031bd9283a755b26d2569bd6b603aa2bbc55fa14d8ea2761e11887ff7d5df",
                      "tx_pos": 0, "value": 13994571042}


def input_component(sats=1000, tok=0, category=CATEGORY, pubkey=PUBKEY, txid=None, index=1):
    comp = pb.Component(salt_commitment=SALT_COMMITMENT)
    comp.input.prev_txid = sha256(b'some txid') if txid is None else txid
    comp.input.prev_index = index
    comp.input.pubkey = pubkey
    comp.input.amount = sats
    if tok is not None and (tok or category is None):
        comp.input.token.category = CATEGORY if category is None else category
        comp.input.token.amount = tok
    return comp


def output_component(sats=1000, tok=0, category=CATEGORY, script=P2PKH, force_token=False):
    comp = pb.Component(salt_commitment=SALT_COMMITMENT)
    comp.output.scriptpubkey = script
    comp.output.amount = sats
    if tok or force_token:
        comp.output.token.category = category
        comp.output.token.amount = tok
    return comp


def blank_component():
    return pb.Component(salt_commitment=SALT_COMMITMENT, blank={})


def covert(comp, privkey=ROUND_PRIV):
    ser = comp if isinstance(comp, bytes) else comp.SerializeToString()
    return pb.CovertComponent(signature=schnorr.sign(privkey, sha256(ser)), component=ser)


def old_covert(newmsg):
    return old_pb.CovertComponent(signature=newmsg.signature, component=newmsg.component)


def with_unknown_field(blob, payload=b'\x00'):
    assert len(payload) < 128
    return blob + bytes([0x7a, len(payload)]) + payload


def nested(field_number, inner_blob, salt_commitment=SALT_COMMITMENT):
    assert len(inner_blob) < 128 * 128 and len(salt_commitment) == 32
    length = bytes([len(inner_blob)]) if len(inner_blob) < 128 else bytes([len(inner_blob) & 0x7f | 0x80,
                                                                           len(inner_blob) >> 7])
    return bytes([0x0a, 32]) + salt_commitment + bytes([field_number << 3 | 2]) + length + inner_blob


def serialized(components):
    return [c.SerializeToString() for c in components]


class TestWireFormatAndParsing(unittest.TestCase):

    def roundtrip(self, old_msg, new_cls):
        blob = old_msg.SerializeToString()
        new_msg = new_cls()
        self.assertEqual(new_msg.ParseFromString(blob), len(blob))
        self.assertEqual(new_msg.SerializeToString(), blob)
        return new_msg

    def fails(self, message, blob):
        with self.assertRaises(ValidationError) as cm:
            tt.strict_parse_component(blob)
        self.assertEqual(cm.exception.args[0], message)

    def test_wire_format_strict_parsing_and_frame_limits(self):
        # Roundtrip compatibility with alpha13 wire messages.
        self.roundtrip(old_pb.Component(salt_commitment=SALT_COMMITMENT, blank={}), pb.Component)
        hello = old_pb.ServerHello(tiers=[10000], num_components=23, component_feerate=1000,
                                   min_excess_fee=10, max_excess_fee=300000, donation_address='x')
        self.assertEqual(len(self.roundtrip(hello, pb.ServerHello).token_tiers), 0)

        token_tier = make_token_tier()
        begin = pb.FusionBegin(tier=10000, covert_domain=b'd', covert_port=1, server_time=5, token_tier=token_tier)
        self.assertEqual(pb.FusionBegin.FromString(begin.SerializeToString()).token_tier, token_tier)

        self.assertEqual(pb.ServerMessage(error=pb.Error(message='no')).SerializeToString(),
                         old_pb.ServerMessage(error=old_pb.Error(message='no')).SerializeToString())

        # Alpha13 drops unknown token fields, whereas token rules refuse token data outside a token round.
        for comp in (input_component(sats=1000, tok=5 * Q), output_component(sats=1000, tok=5 * Q)):
            seen = validation.proto_strict_parse(old_pb.Component(), comp.SerializeToString())
            self.assertLess(abs(validation.component_contrib(seen, FEERATE)), 2000)
            self.assertEqual(abs(unpack_contrib(tt.component_contrib(comp, FEERATE))[1]), 5 * Q)
        with self.assertRaises(ValidationError) as cm:
            tt.check_covert_component(covert(input_component(tok=5 * Q)), ROUND_PUB, FEERATE, None)
        self.assertEqual(cm.exception.args[0], "token data outside a CashTokenFusion round")

        # Unknown fields rejected at every protobuf nesting level (differential against alpha13).
        inp = input_component(tok=Q).input
        out = output_component(sats=1000, tok=Q).output
        self.fails("has extra fields", with_unknown_field(input_component().SerializeToString()))
        self.fails("has extra fields", nested(2, with_unknown_field(input_component().input.SerializeToString())))
        self.fails("has extra fields", nested(3, with_unknown_field(output_component().output.SerializeToString())))
        self.fails("has extra fields", nested(4, with_unknown_field(b'')))
        for number, msg in ((2, inp), (3, out)):
            bare = type(msg).FromString(msg.SerializeToString())
            bare.ClearField('token')
            tok_blob = with_unknown_field(msg.token.SerializeToString())
            tok_field = bytes([(5 if number == 2 else 3) << 3 | 2, len(tok_blob)]) + tok_blob
            self.fails("has extra fields", nested(number, bare.SerializeToString() + tok_field))

        padded = nested(2, with_unknown_field(input_component(sats=5000).input.SerializeToString(), bytes(100)))
        msg = covert(padded)
        self.assertEqual(validation.check_covert_component(old_covert(msg), ROUND_PUB, FEERATE)[1], 5000 - 141)
        with self.assertRaises(ValidationError) as cm:
            tt.check_covert_component(msg, ROUND_PUB, FEERATE)
        self.assertEqual(cm.exception.args[0], "has extra fields")

        # Component, MAX_MONEY, covert message, and socket frame caps.
        biggest = input_component(sats=2**64 - 1, tok=tt.MAX_TOKEN_AMOUNT, pubkey=PUBKEY_UNCOMPRESSED,
                                  index=2**32 - 1)
        blob = biggest.SerializeToString()
        self.assertEqual(len(blob), 201)
        tt.strict_parse_component(blob)
        plain_max = input_component(sats=tt.MAX_MONEY, pubkey=PUBKEY_UNCOMPRESSED, index=2**32 - 1).SerializeToString()
        tt.check_covert_component(covert(plain_max), ROUND_PUB, FEERATE)
        for over_comp in (
            input_component(sats=tt.MAX_MONEY + 1, pubkey=PUBKEY_UNCOMPRESSED, index=0).SerializeToString(),
            output_component(sats=tt.MAX_MONEY + 1).SerializeToString(),
        ):
            with self.assertRaises(ValidationError) as cm:
                tt.check_covert_component(covert(over_comp), ROUND_PUB, FEERATE)
            self.assertEqual(cm.exception.args[0], "amount out of range")

        self.fails("decode error", bytes([0xff]) * tt.MAX_COMPONENT_SIZE)
        self.fails("component too long", bytes([0xff]) * (tt.MAX_COMPONENT_SIZE + 1))

        signed = covert(input_component(sats=1000))
        with_key = pb.CovertComponent(round_pubkey=ROUND_PUB, signature=signed.signature, component=signed.component)
        first = with_unknown_field(with_key.SerializeToString(), bytes(127))
        pad = tt.MAX_COVERT_MESSAGE_SIZE - len(first) - 2
        tt.check_covert_component(pb.CovertComponent.FromString(with_unknown_field(first, bytes(pad))),
                                  ROUND_PUB, FEERATE)
        with self.assertRaises(ValidationError) as cm:
            tt.check_covert_component(pb.CovertComponent.FromString(with_unknown_field(first, bytes(pad + 1))),
                                      ROUND_PUB, FEERATE)
        self.assertEqual(cm.exception.args[0], "covert message too long")

        def pair():
            ours, theirs = socket.socketpair()
            self.addCleanup(ours.close)
            self.addCleanup(theirs.close)
            conn = Connection(ours, 5)
            tt.limit_covert_frames(conn)
            return conn, theirs

        def header(n):
            return Connection.magic + n.to_bytes(4, 'big')

        receiver, sender = pair()
        payload = bytes(tt.MAX_COVERT_FRAME_SIZE)
        sender.sendall(header(len(payload)) + payload)
        self.assertEqual(receiver.recv_message(timeout=5), payload)

        receiver, sender = pair()
        sender.sendall(header(tt.MAX_COVERT_FRAME_SIZE + 1))
        with self.assertRaises(BadFrameError) as cm:
            receiver.recv_message(timeout=5)
        self.assertEqual(cm.exception.args[0], 'Got a frame with msg_length=404 > 403 (max)')


class TestContributionAndTierValidation(unittest.TestCase):

    def test_contribs_tier_bounds_and_initial_hash(self):
        rng = random.Random(1)
        for _ in range(60):
            kind = rng.choice('iob')
            comp = (input_component(sats=rng.randrange(2**64), pubkey=rng.choice((PUBKEY, PUBKEY_UNCOMPRESSED)))
                    if kind == 'i' else
                    output_component(sats=rng.randrange(2**64), script=rng.choice((P2PKH, P2SH, P2SH32)))
                    if kind == 'o' else blank_component())
            old = old_pb.Component.FromString(comp.SerializeToString())
            for feerate in (1000, 1234):
                self.assertEqual(tt.component_contrib(comp, feerate), validation.component_contrib(old, feerate))

        # Token output fee scales with compactsize of amount and matches real tx serialization + wallet dust.
        addr = Address.from_P2PKH_hash(hash160(PUBKEY))
        for amount, size in ((1, 69), (252, 69), (253, 71), (0x10000, 73), (tt.MAX_TOKEN_AMOUNT, 77)):
            tx = Transaction.from_io([], [(TYPE_ADDRESS, addr, 1000)], token_datas=[tt.fungible(CATEGORY, amount)])
            self.assertEqual(len(tx.serialize_output_n_bytes(0)), size)
            self.assertEqual(unpack_contrib(tt.component_contrib(output_component(sats=1000, tok=amount), FEERATE)),
                             (-1000 - size, -amount))
            for script in (P2PKH, P2SH, P2SH32):
                self.assertEqual(tt.token_dust(script, CATEGORY, amount),
                                 ecwallet.calc_dust(script, tt.fungible(CATEGORY, amount)))

        # Packing never carries across BCH/token boundary even at extreme counts.
        n = 2**29 - 1
        worst_in = tt.component_contrib(input_component(sats=2**64 - 1, tok=tt.MAX_TOKEN_AMOUNT), 5000)
        worst_out = tt.component_contrib(output_component(sats=2**64 - 1, tok=tt.MAX_TOKEN_AMOUNT, script=P2SH32), 5000)
        for one, sign in ((worst_in, 1), (worst_out, -1)):
            total = n * one - sign * n * (2**64 - 1)
            bch, tok = unpack_contrib(total)
            self.assertEqual(tok, sign * n * tt.MAX_TOKEN_AMOUNT)
            self.assertLess(abs(bch), 2**(tt.TOKEN_SHIFT - 1))
            self.assertLess(abs(total), validation.pedersen.order // 2**60)

        def bad(message, **kwargs):
            with self.assertRaises(ValidationError) as cm:
                tt.check_token_tier(make_token_tier(**kwargs))
            self.assertEqual(cm.exception.args[0], message)

        tt.check_token_tier(make_token_tier())
        tt.check_token_tier(make_token_tier(quantum=1, max_units=1, output_value=705,
                                            min_input_value=tt.MIN_TOKEN_TIER_INPUT_VALUE,
                                            max_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE))
        tt.check_token_tier(make_token_tier(output_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE,
                                            min_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE,
                                            max_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE))
        tt.check_token_tier(make_token_tier(quantum=tt.MAX_TOKEN_AMOUNT // 12, max_units=1))

        bad("bad category", category=bytes(31))
        bad("bad quantum", quantum=0)
        bad("bad max_units", max_units=0)
        bad("token amounts exceed the maximum token amount", quantum=2**62, max_units=2)
        bad("CashTokenFusion floors exceed the maximum token supply", quantum=1 << 60, max_units=1)
        bad("CashTokenFusion floors exceed the maximum token supply", quantum=tt.MAX_TOKEN_AMOUNT, max_units=1)
        bad("bad output value", output_value=704)
        bad("bad output value", output_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE + 1)
        bad("bad input value range", min_input_value=0)
        bad("bad input value range", min_input_value=tt.MIN_TOKEN_TIER_INPUT_VALUE - 1)
        bad("bad input value range", max_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE + 1)
        bad("bad input value range", max_input_value=2**64 - 1)
        bad("bad input value range", min_input_value=1001)
        bad("bad input value range", max_input_value=999)
        tt.check_token_tier(make_token_tier(output_value=1000, min_input_value=546,
                                            max_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE))
        bad("bad input value range", output_value=1000, min_input_value=546,
            max_input_value=tt.MAX_TOKEN_TIER_OUTPUT_VALUE + 1)
        bad("bad CashTokenFusion floors", min_token_inputs=5)
        bad("bad CashTokenFusion floors", min_fused_outputs=11)
        bad("bad CashTokenFusion floors", min_token_inputs=tt.MAX_TOKEN_TIER_FLOOR_TOKEN_INPUTS + 1)
        bad("bad CashTokenFusion floors", min_fused_outputs=tt.MAX_TOKEN_TIER_FLOOR_FUSED_OUTPUTS + 1)
        bad("bad CashTokenFusion floors", max_units=1, min_fused_outputs=76)

        # Every entry point rejects a bad TokenTier.
        comp = output_component(sats=1000, tok=Q).SerializeToString()
        bad_tier = make_token_tier(quantum=0)
        for call in (
            lambda: tt.check_covert_component(covert(comp), ROUND_PUB, FEERATE, bad_tier),
            lambda: tt.summarize_components([comp], bad_tier),
            lambda: tt.check_before_signing([comp], [comp], bad_tier, 1),
            lambda: tt.tx_from_components([comp], bytes(32), bad_tier),
            lambda: tt.split_token_amounts([5 * Q], bad_tier, random.Random(1)),
            lambda: tt.validate_proof_internal(b'', None, [comp], set(), FEERATE, bad_tier),
            lambda: tt.gen_components(1, [], [], FEERATE, bad_tier),
            lambda: tt.check_own_tokens([], [], bad_tier),
        ):
            with self.assertRaises(ValidationError):
                call()

        for good in (tt.MIN_NUM_COMPONENTS, 23, tt.MAX_NUM_COMPONENTS):
            tt.check_num_components(good)
        for bad_n in (0, 16, 41):
            with self.assertRaises(ValidationError):
                tt.check_num_components(bad_n)

        # Initial hash matches alpha13 when token_tier is None, and commits to version + every TokenTier field.
        args = (10000, b'covert.example.org', 8777, False, 1700000000)
        self.assertEqual(tt.calc_initial_hash(Protocol.VERSION, *args), util.calc_initial_hash(*args))
        base = tt.calc_initial_hash(tt.VERSION, *args, token_tier=make_token_tier())
        seen = {base, tt.calc_initial_hash(tt.VERSION, *args)}
        for change in (dict(category=OTHER_CATEGORY), dict(quantum=2 * Q), dict(max_units=99),
                       dict(output_value=1001), dict(min_token_inputs=7), dict(min_fused_outputs=13),
                       dict(min_input_value=651), dict(max_input_value=1501)):
            h = tt.calc_initial_hash(tt.VERSION, *args, token_tier=make_token_tier(**change))
            self.assertNotIn(h, seen)
            seen.add(h)
        self.assertEqual(len(seen), 2 + len(pb.TokenTier.DESCRIPTOR.fields))


class TestComponentRules(unittest.TestCase):

    def check_fails(self, message, comp, token_tier):
        blob = comp.SerializeToString()
        with self.assertRaises(ValidationError) as cm:
            tt.check_covert_component(covert(blob), ROUND_PUB, FEERATE, token_tier)
        self.assertEqual(cm.exception.args[0], message)
        with self.assertRaises(ValidationError) as cm2:
            tt.summarize_components([blob], token_tier)
        self.assertEqual(cm2.exception.args[0], message)

    def test_differential_plain_and_token_component_rules(self):
        token_tier = make_token_tier()
        plain_cases = [
            input_component(sats=5000), input_component(sats=0, pubkey=PUBKEY_UNCOMPRESSED, index=0),
            input_component(txid=bytes(31)), input_component(pubkey=bytes([4]) + bytes(32)),
            output_component(sats=10000), output_component(sats=dust_limit(len(P2SH32)), script=P2SH32),
            output_component(sats=518), output_component(sats=10000, script=bytes([0x6a, 1, 1])),
            blank_component(), pb.Component(salt_commitment=SALT_COMMITMENT),
            pb.Component(salt_commitment=bytes(31), blank={}), b'',
        ]
        for case in plain_cases:
            msg = covert(case)
            try:
                expect = validation.check_covert_component(old_covert(msg), ROUND_PUB, FEERATE)
            except ValidationError as e:
                for tier in (None, token_tier):
                    with self.assertRaises(ValidationError) as cm:
                        tt.check_covert_component(msg, ROUND_PUB, FEERATE, tier)
                    self.assertEqual(cm.exception.args, e.args)
            else:
                for tier in (None, token_tier):
                    self.assertEqual(tt.check_covert_component(msg, ROUND_PUB, FEERATE, tier), expect)

        # Covert signature checks
        msg = covert(input_component())
        with self.assertRaises(ValidationError):
            tt.check_covert_component(pb.CovertComponent(signature=msg.signature[:63], component=msg.component),
                                      ROUND_PUB, FEERATE)
        with self.assertRaises(ValidationError):
            tt.check_covert_component(covert(input_component(), privkey=KEYS[2][0]), ROUND_PUB, FEERATE)

        # Valid token inputs & outputs pass both server check_covert_component and client summarize_components
        for sats in (650, 1000, 1500):
            blob = input_component(sats=sats, tok=3 * Q + 5).SerializeToString()
            tt.check_covert_component(covert(blob), ROUND_PUB, FEERATE, token_tier)
            tt.summarize_components([blob], token_tier)
        for amount in (1, Q - 1, Q, 100 * Q):
            for script in (P2PKH, P2SH, P2SH32):
                blob = output_component(sats=1000, tok=amount, script=script).SerializeToString()
                tt.check_covert_component(covert(blob), ROUND_PUB, FEERATE, token_tier)
                tt.summarize_components([blob], token_tier)

        # Invalid token inputs & outputs fail identically in server check_covert_component and client summarize_components
        for expected_msg, bad_comp in (
            ("token input below quantum", input_component(tok=Q - 1)),
            ("token input below quantum", input_component(tok=1)),
            ("token input value out of range", input_component(sats=0, tok=Q)),
            ("token input value out of range", input_component(sats=649, tok=Q)),
            ("token input value out of range", input_component(sats=1501, tok=Q)),
            ("wrong token category", input_component(tok=Q, category=OTHER_CATEGORY)),
            ("bad token amount", input_component(tok=0, category=None)),
            ("bad token amount", input_component(tok=tt.MAX_TOKEN_AMOUNT + 1)),
            ("token output must carry the fixed satoshi value", output_component(sats=999, tok=Q)),
            ("token amount not allowed for this quantum", output_component(sats=1000, tok=Q + 1)),
            ("token amount not allowed for this quantum", output_component(sats=1000, tok=101 * Q)),
            ("bad token amount", output_component(sats=1000, tok=0, force_token=True)),
            ("output is not address", output_component(sats=1000, tok=Q, script=bytes([0x6a, 1, 1]))),
        ):
            self.check_fails(expected_msg, bad_comp, token_tier)

        # Exact quantum is fused, not a remainder
        no_fused = make_token_tier(max_units=0)
        tt.check_token_output(output_component(sats=1000, tok=Q - 1).output, no_fused)
        with self.assertRaises(ValidationError):
            tt.check_token_output(output_component(sats=1000, tok=Q).output, no_fused)


class TestRoundChecks(unittest.TestCase):
    slots = 12

    def player(self, seed, inputs=1, fused=2, bch_in=40000, bch_out=30000):
        """One balanced token contribution, padded with unique blanks."""
        def txid(k):
            return sha256(bytes([seed, k]))

        def script(k):
            return Address.from_P2PKH_hash(hash160(txid(k))).to_script()

        components = [input_component(tok=(fused - inputs + 1 if k == 0 else 1) * Q, txid=txid(k))
                      for k in range(inputs)]
        components.extend(output_component(tok=Q, script=script(k)) for k in range(fused))
        if bch_in:
            components.append(input_component(sats=bch_in, txid=txid(99)))
        if bch_out:
            components.append(output_component(sats=bch_out, script=script(99)))
        components.extend(pb.Component(salt_commitment=txid(k), blank={}) for k in range(len(components), self.slots))
        return serialized(components)

    def setUp(self):
        self.tier = make_token_tier()
        # Include an unmerged remainder and both P2SH output sizes in the list checks.
        self.mine = serialized([input_component(tok=3 * Q + 7, txid=sha256(b'my tok')),
                                input_component(sats=50000, txid=sha256(b'my bch')),
                                output_component(tok=2 * Q, script=P2SH), output_component(tok=Q, script=P2SH32),
                                output_component(tok=7), output_component(sats=20000)]) + self.player(200)[6:]
        self.others = [blob for n in range(6) for blob in self.player(n)]
        self.all = self.mine + self.others

    def fails(self, message, components, mine=None, **kw):
        tier = kw.pop('tier', self.tier)
        count = kw.pop('count', len(components))
        with self.assertRaises(FusionError) as cm:
            tt.check_before_signing(components, mine or self.mine, tier, count, **kw)
        self.assertEqual(cm.exception.args[0], message)

    def test_before_signing_and_before_blame_checks(self):
        # Membership, count, and minimum player checks.
        tt.check_before_signing(self.all, self.mine, self.tier, len(self.all))
        self.fails('Component count does not match the commitments.', self.all, count=len(self.all) - 1)
        self.fails('Commitment count is not a multiple of player component count.', self.all + self.mine[:1])
        self.fails('Server component list includes duplicates.', self.all[:-1] + self.others[:1])
        self.fails('One or more of my components missing.', self.all[1:] + self.player(90)[:1])
        mine_two = self.player(90, 3, 6)
        self.fails('Too few players in this round.', mine_two + self.player(94, 3, 6), mine_two)

        # Duplicate input outpoint with distinct salt commitment.
        duplicate = pb.Component.FromString(self.others[0])
        duplicate.salt_commitment = sha256(b'diff')
        repeated = self.all[:-1] + [duplicate.SerializeToString()]
        self.fails('Server component list includes duplicate inputs.', repeated)
        self.assertEqual(tt.find_duplicate_input_outpoints(self.all), set())
        self.assertEqual(tt.find_duplicate_input_outpoints(repeated), {(duplicate.input.prev_txid, 1)})

        # Token conservation, privacy floors, and foreign component counts.
        unbalanced = self.all.copy()
        unbalanced[self.slots + 1] = blank_component().SerializeToString()
        self.fails('Token inputs and outputs do not balance.', unbalanced)
        for floor in (dict(min_token_inputs=8), dict(min_fused_outputs=15)):
            self.fails('Too few token components for privacy.', self.all, tier=make_token_tier(**floor))
        blanks = [blob for n in range(5) for blob in self.player(n, 0, 0, 0, 0)]
        self.fails('Too few components from other players.', self.mine + blanks)

        plain = [blob for n in range(10, 13) for blob in self.player(n, 0, 0)]
        at_limit = self.player(52, 2, 5)
        four = self.others[:4 * self.slots]
        tt.check_before_signing(at_limit + four + plain[:self.slots], at_limit, self.tier, 6 * self.slots)
        self.fails('Too few token components for privacy.', at_limit + four + plain, at_limit)
        for mine, peers in ((self.player(50, 4, 8, 0, 0), self.player(0, 1, 3) + self.player(1, 1, 3)),
                            (self.player(54, 3, 6), self.others[:3 * self.slots])):
            rest = plain[:5 * self.slots - len(peers)]
            self.fails('Too few token components from other players.', mine + peers + rest, mine)

        # Fee contribution floor.
        fees = dict(component_feerate=FEERATE, min_excess_fee=12, my_excess_fee=12)
        tt.check_before_signing(self.all, self.mine, self.tier, len(self.all), **fees)
        low = self.all[:-self.slots] + self.player(205, bch_in=10000, bch_out=150000)
        self.fails('Transaction fee contribution is below protocol minimum.', low, **fees)

        # Blame phase requires at least three foreign players and exact list integrity.
        for count in (3, 6):
            tt.check_before_blame(self.mine + self.others[:count * self.slots], self.mine, self.tier, len(self.all))
        for components, message in (
            (self.mine, 'Too few components from other players to enter blame.'),
            (self.all[:3 * self.slots], 'Too few components from other players to enter blame.'),
            (self.all + self.others[:1], 'Server sent more components than commitments.'),
            (self.all[:-1] + self.others[:1], 'Server component list includes duplicates.'),
            (self.all[1:], 'One or more of my components missing.'),
        ):
            with self.assertRaises(FusionError) as cm:
                tt.check_before_blame(components, self.mine, self.tier, len(self.all))
            self.assertEqual(cm.exception.args[0], message)

        # Plain BCH rounds enforce foreign component floor when tier is None.
        mine_plain = self.player(202, 0, 0)
        plain_all = mine_plain + [blob for n in range(5) for blob in self.player(n, 0, 0)]
        tt.check_before_signing(plain_all, mine_plain, None, len(plain_all))
        self.fails('Too few components from other players.', plain_all[:-self.slots] + self.player(9, 0, 0, 0, 0),
                   mine_plain, tier=None)


class TestTransactionIdentityAndSplit(unittest.TestCase):
    SESSION_HASH = sha256(b'session')

    def test_tx_from_components_and_op_return(self):
        plain = serialized([
            input_component(sats=50000, txid=sha256(b'a')), output_component(sats=20000), blank_component(),
            input_component(sats=70000, txid=sha256(b'b'), pubkey=PUBKEY_UNCOMPRESSED, index=0),
            output_component(sats=30000, script=P2SH), output_component(sats=30000, script=P2SH32),
        ])
        tx, idx = tt.tx_from_components(plain, self.SESSION_HASH)
        old_tx, old_idx = util.tx_from_components(plain, self.SESSION_HASH)
        self.assertEqual((idx, tx.serialize(), tx.token_datas()), (old_idx, old_tx.serialize(), [None] * 4))
        self.assertEqual(tx.serialize_preimage_bytes(0, 0x41), old_tx.serialize_preimage_bytes(0, 0x41))

        # Token data alters sighash preimage
        tok_comps = plain + serialized([
            input_component(sats=800, tok=3 * Q + 7, txid=sha256(b'c')),
            output_component(sats=1000, tok=3 * Q), output_component(sats=1000, tok=7, script=P2SH32),
        ])
        tier = make_token_tier()
        tok_tx, _ = tt.tx_from_components(tok_comps, self.SESSION_HASH, tier)
        stripped = []
        for blob in tok_comps:
            comp = pb.Component.FromString(blob)
            if comp.WhichOneof('component') == 'input':
                comp.input.ClearField('token')
            elif comp.WhichOneof('component') == 'output':
                comp.output.ClearField('token')
            stripped.append(comp.SerializeToString())
        stripped_tx, _ = util.tx_from_components(stripped, self.SESSION_HASH)
        self.assertNotEqual(tok_tx.serialize_preimage_bytes(2, 0x41), stripped_tx.serialize_preimage_bytes(2, 0x41))

        # Bad/padded components are rejected by tx_from_components
        padded = nested(2, with_unknown_field(input_component(sats=5000).input.SerializeToString(), bytes(100)))
        for bad in (padded, input_component(tok=Q).SerializeToString()):
            with self.assertRaises(ValidationError):
                tt.tx_from_components(plain + [bad], self.SESSION_HASH, None)

        # OP_RETURN parser: FUZ\x00 for plain BCH, FUZ\x01 + 8B quantum for CashTokenFusion
        plain_script = old_tx.outputs()[0][1].script
        token_script = tok_tx.outputs()[0][1].script
        self.assertTrue(plain_script.startswith(b'\x6a\x04FUZ\x00\x20'))
        self.assertTrue(token_script.startswith(b'\x6a\x04FUZ\x01\x20'))
        self.assertEqual(tt.parse_fusion_op_return(plain_script), (self.SESSION_HASH, None))
        self.assertEqual(tt.parse_fusion_op_return(token_script), (self.SESSION_HASH, Q))
        for bad_script in (b'', plain_script[:-1], plain_script + bytes([8]) + Q.to_bytes(8, 'big'),
                           token_script[:-9], token_script[:-8] + bytes(8),
                           token_script[:-9] + bytes([7]) + b'\x01' * 8,
                           token_script[:-1], P2PKH):
            self.assertIsNone(tt.parse_fusion_op_return(bad_script))

        # Sighash type selection and invalid-type rejection; 0x61 binds peer inputs while 0x41 does not.
        self.assertEqual((tt.sighash_type(None), tt.sighash_type(tier)), (0x41, 0x61))
        with self.assertRaises(ValueError):
            tt.serialize_preimage_bytes(tok_tx, 0, 0x01)
        ins = tok_tx.inputs()
        tok_idx = next(i for i, inp in enumerate(ins) if inp.get('token_data') is not None)
        plain_idx = next(i for i, inp in enumerate(ins) if inp.get('token_data') is None)
        base41 = tt.tx_sighash(tok_tx, plain_idx, None, use_cache=False)
        base61 = tt.tx_sighash(tok_tx, plain_idx, tier, use_cache=False)
        ins[tok_idx]['value'] += 1
        self.assertEqual(tt.tx_sighash(tok_tx, plain_idx, None, use_cache=False), base41)
        self.assertNotEqual(tt.tx_sighash(tok_tx, plain_idx, tier, use_cache=False), base61)
        ins[tok_idx]['value'] -= 1
        ins[tok_idx]['token_data'] = tt.fungible(CATEGORY, 3 * Q + 6)
        self.assertEqual(tt.tx_sighash(tok_tx, plain_idx, None, use_cache=False), base41)
        self.assertNotEqual(tt.tx_sighash(tok_tx, plain_idx, tier, use_cache=False), base61)

        # Tier coin eligibility and CashTokens genesis identity-output traversal.
        HasAmount, HasNFT = token.Structure.HasAmount, token.Structure.HasNFT
        self.assertTrue(tt.is_token_tier_coin(tt.fungible(CATEGORY, Q), 650, tier))
        self.assertTrue(tt.is_token_tier_coin(tt.fungible(CATEGORY, tt.MAX_TOKEN_AMOUNT), 1500, tier))
        for td, sats in (
            (None, 1000), (tt.fungible(OTHER_CATEGORY, Q), 1000), (tt.fungible(CATEGORY, 0), 1000),
            (tt.fungible(CATEGORY, 1), 1000), (tt.fungible(CATEGORY, Q - 1), 1000),
            (token.OutputData(id=CATEGORY, amount=Q, bitfield=HasAmount | HasNFT), 1000),
            (tt.fungible(CATEGORY, Q), 649), (tt.fungible(CATEGORY, Q), 1501),
        ):
            self.assertFalse(tt.is_token_tier_coin(td, sats, tier))

        addr = Address.from_P2PKH_hash(hash160(PUBKEY))

        def make_tx(inputs, token_datas):
            txins = [dict(address=addr, prevout_hash=h, prevout_n=n, num_sig=1, signatures=[None], type='p2pkh',
                          x_pubkeys=[PUBKEY.hex()], pubkeys=[PUBKEY.hex()], sequence=0xffffffff, value=1000)
                     for h, n in inputs]
            return Transaction.from_io(txins, [(TYPE_ADDRESS, addr, 1000) for _ in token_datas],
                                       token_datas=list(token_datas))

        cat_a, cat_b = 'aa' * 32, 'bb' * 32
        tok_a = token.OutputData(id=cat_a, amount=1000, bitfield=HasAmount)
        tok_b = token.OutputData(id=cat_b, amount=7, bitfield=HasAmount)
        genesis_a = make_tx([(cat_a, 0)], [None, tok_a])
        genesis_b = make_tx([(cat_b, 0)], [tok_b])
        not_genesis = make_tx([(cat_a, 1)], [None, tok_a])
        plain_out0 = make_tx([(cat_a, 0)], [None, None])
        self.assertEqual(tt.find_identity_outputs({'ng': not_genesis, 'p': plain_out0}), set())

        move1 = make_tx([('ee' * 32, 3), ('ga', 0)], [None, None])
        rival = make_tx([('ga', 0)], [None])
        after_rival = make_tx([('r', 0)], [None])
        side = make_tx([('ga', 1)], [tok_a])
        known = [('ga', genesis_a), ('gb', genesis_b), ('m1', move1), ('r', rival), ('ar', after_rival), ('s', side)]
        expected = {('ga', 0), ('gb', 0), ('m1', 0), ('r', 0), ('ar', 0)}
        for order in itertools.islice(itertools.permutations(known), 12):
            self.assertEqual(tt.find_identity_outputs(dict(order)), expected)

        loop_a = make_tx([(cat_a, 0), ('lb', 0)], [None, tok_a])
        loop_b = make_tx([('la', 0)], [None])
        self.assertEqual(tt.find_identity_outputs({'la': loop_a, 'lb': loop_b}), {('la', 0), ('lb', 0)})

    def test_split_token_amounts(self):
        rng = random.Random(3)
        tier10 = make_token_tier(max_units=10)
        for bad in ([], [Q - 1, Q - 1], [51 * Q], [Q, Q, Q]):
            self.assertIsNone(tt.split_token_amounts(bad, tier10, rng))
        self.assertIsNone(tt.split_token_amounts([11 * Q], tier10, rng, max_outputs=1))
        self.assertIsNone(tt.split_token_amounts([5 * Q], tier10, rng, max_outputs=0))
        self.assertEqual(tt.split_token_amounts([Q + 5], tier10, rng), ([Q], [5]))
        self.assertEqual(tt.split_token_amounts([50 * Q], tier10, rng), ([10 * Q] * 5, []))

        seen_counts = set()
        for _ in range(500):
            q = rng.choice((1, 7, 10**3, Q))
            max_units = rng.choice((1, 2, 10, 100))
            max_outputs = rng.choice((1, 2, 3, tt.MAX_OWN_FUSED_OUTPUTS))
            tier = make_token_tier(quantum=q, max_units=max_units)
            amounts = [rng.randrange(1, 40 * q + 1) for _ in range(rng.randint(1, tt.MAX_OWN_TOKEN_INPUTS))]
            units = sum(a // q for a in amounts)
            res = tt.split_token_amounts(amounts, tier, rng, max_outputs)
            if units < 1 or units > max_outputs * max_units:
                self.assertIsNone(res)
                continue
            fused, remainders = res
            self.assertEqual(sum(fused) + sum(remainders), sum(amounts))
            self.assertEqual(remainders, [a % q for a in amounts if a % q])
            self.assertTrue(all(tt.is_fused_amount(f, q, max_units) for f in fused))
            if units >= 2 and max_outputs >= 2:
                self.assertGreaterEqual(len(fused), 2)
            tt.check_own_tokens(amounts, fused + remainders, tier)
            seen_counts.add(len(fused))
        self.assertEqual(seen_counts, {1, 2, 3, 4, 5})

        # Fused outputs depend only on total quanta, not per-input division or remainders
        tier = make_token_tier()
        for seed in range(40):
            total = random.Random(seed).randint(2, 60)
            whole = tt.split_token_amounts([total * Q], tier, random.Random(seed))[0]
            cut = random.Random(seed + 99).randint(1, total - 1)
            self.assertEqual(tt.split_token_amounts([cut * Q + 5, (total - cut) * Q + 9], tier, random.Random(seed))[0],
                             whole)

        # Uniform bounded composition sampler: exact counts, unbiased distribution, and huge max_units speed
        for k in range(1, 5):
            for limit in (2, 4, 6):
                for total in range(k, k * limit + 1):
                    brute = sum(1 for tup in itertools.product(range(1, limit + 1), repeat=k) if sum(tup) == total)
                    self.assertEqual(tt._count_bounded_compositions(k, total, limit), brute)
        rng_u = random.Random(42)
        total_ways = tt._count_bounded_compositions(3, 12, 8)
        self.assertEqual(total_ways, 46)
        counts = {}
        n_draws = total_ways * 200
        for _ in range(n_draws):
            tup = tuple(tt.sample_bounded_composition(3, 12, 8, rng_u))
            counts[tup] = counts.get(tup, 0) + 1
        self.assertEqual(len(counts), total_ways)
        expected = n_draws / total_ways
        for tup, c in counts.items():
            self.assertTrue(0.75 * expected <= c <= 1.25 * expected, (tup, c, expected))
        huge = tt.sample_bounded_composition(6, 3 * 10**9, 10**9, rng_u)
        self.assertEqual((len(huge), sum(huge)), (6, 3 * 10**9))
        self.assertTrue(all(1 <= x <= 10**9 for x in huge))


class Player:
    """In-process balanced token member for commitment, proof, and round tests."""

    def __init__(self, token_amounts, plain_inputs, n_plain_outputs, token_tier, rng, excess=12):
        self.keys, self.inputs, self.outputs = {}, [], []
        for amount in token_amounts:
            self.inputs.append(((sha256(rng.getrandbits(64).to_bytes(8, 'big')).hex(), 1),
                                (self.new_key(), rng.choice((650, 700, 1000, 1500)), amount)))
        for sats in plain_inputs:
            self.inputs.append(((sha256(rng.getrandbits(64).to_bytes(8, 'big')).hex(), 0), (self.new_key(), sats, 0)))
        if token_amounts:
            fused, remainders = tt.split_token_amounts(token_amounts, token_tier, rng, max_outputs=3)
            for amount in fused + remainders:
                self.outputs.append((token_tier.output_value, self.new_address(), amount))
        category = token_tier.category if token_tier is not None else None
        left = sum(v for _, (_, v, _) in self.inputs) - 141 * len(self.inputs) - excess
        left -= sum(v + size_of_output(token.wrap_spk(tt.fungible(category, t), P2PKH)) for v, _a, t in self.outputs)
        left -= 34 * n_plain_outputs
        for _ in range(n_plain_outputs - 1):
            v = 10000 + rng.randrange(5000)
            self.outputs.append((v, self.new_address(), 0))
            left -= v
        self.outputs.append((left, self.new_address(), 0))
        self.excess = excess
        self.token_tier = token_tier

    def new_key(self):
        priv, _pub_u, pub_c = gen_keypair()
        self.keys[pub_c] = priv
        return pub_c

    def new_address(self):
        return Address.from_P2PKH_hash(hash160(self.new_key()))

    def commit(self, num_components):
        num_blanks = num_components - len(self.inputs) - len(self.outputs)
        (self.commitments, self.slots, self.components, self.proofs, self.privkeys), self.total, nonce = \
            tt.gen_components(num_blanks, self.inputs, self.outputs, FEERATE, self.token_tier)
        return old_pb.PlayerCommit(initial_commitments=self.commitments, excess_fee=self.excess,
                                   pedersen_total_nonce=nonce, random_number_commitment=bytes(32),
                                   blind_sig_requests=[bytes(32)] * num_components)


class TestCommitmentsAndProofs(unittest.TestCase):
    NUM = 8

    def test_commitments_proofs_and_blame_validation(self):
        tier = make_token_tier()
        tt.check_own_tokens([5 * Q + 1, 5 * Q + 2],
                            [Q, 2 * Q, 3 * Q, 2 * Q, 2 * Q, 2, 1], tier)
        for ins, outs, msg in (
            ([Q] * 3, [Q] * 3, 'Too many token components of my own.'),
            ([6 * Q], [Q] * 6, 'Too many token components of my own.'),
            ([Q + 1, Q + 2], [2 * Q, 3], 'My token remainders do not match my token inputs.'),
            ([Q + 4], [Q, 1, 3], 'My token remainders do not match my token inputs.'),
            ([3 * Q], [2 * Q], 'My fused outputs do not total the quanta of my token inputs.'),
        ):
            with self.assertRaises(FusionError) as cm:
                tt.check_own_tokens(ins, outs, tier)
            self.assertEqual(cm.exception.args[0], msg)

        # Balanced token player passes unmodified validation.check_playercommit; minted output fails.
        player = Player([3 * Q + 5], [60000], 2, tier, random.Random(1))
        msg = player.commit(self.NUM)
        self.assertEqual(unpack_contrib(player.total), (12, 0))
        validation.check_playercommit(msg, 12, 300000, self.NUM)

        cheater = Player([3 * Q], [60000], 2, tier, random.Random(3))
        for n, (sats, addr, tok) in enumerate(cheater.outputs):
            if tok >= Q:
                cheater.outputs[n] = (sats, addr, tok + Q)
                break
        with self.assertRaises(FusionError):
            cheater.commit(self.NUM)
        with mock.patch.object(tt, 'check_own_tokens', lambda *args: None):
            bad_msg = cheater.commit(self.NUM)
        self.assertEqual(unpack_contrib(cheater.total), (12, -Q))
        with self.assertRaises(ValidationError) as cm:
            validation.check_playercommit(bad_msg, 12, 300000, self.NUM)
        self.assertEqual(cm.exception.args[0], "pedersen commitment mismatch")

        addr = Address.from_P2PKH_hash(hash160(PUBKEY))
        with self.assertRaises(FusionError):
            tt.gen_components(1, [((sha256(b'a').hex(), 0), (PUBKEY, 1000, Q))], [], FEERATE, None)
        with self.assertRaises(FusionError):
            tt.gen_components(1, [], [(1000, addr, Q)], FEERATE, None)

        # Valid proofs, negative proof cases, and rule-breaking padded components.
        player_p = Player([3 * Q + 5], [60000], 2, tier, random.Random(4))
        player_p.commit(self.NUM + 2)
        all_components = sorted(player_p.components)
        for commit_blob, comp_blob, proof in zip(player_p.commitments, player_p.components, player_p.proofs):
            commitment = pb.InitialCommitment.FromString(commit_blob)
            proof.component_idx = all_components.index(comp_blob)
            res = tt.validate_proof_internal(proof.SerializeToString(), commitment, all_components, set(), FEERATE, tier)
            comp = pb.Component.FromString(comp_blob)
            self.assertEqual(res, comp.input if comp.WhichOneof('component') == 'input' else None)

        pick = next(i for i, b in enumerate(player_p.components) if pb.Component.FromString(b).output.token.amount >= Q)
        commitment = pb.InitialCommitment.FromString(player_p.commitments[pick])
        good = player_p.proofs[pick]

        def variant(**changes):
            p = pb.Proof.FromString(good.SerializeToString())
            for k, v in changes.items():
                setattr(p, k, v)
            return p.SerializeToString()

        for msg, blob, bad, use_tier in (
            ("decode error", b'\xff\xff', (), tier),
            ("component index out of range", variant(component_idx=len(all_components)), (), tier),
            ("component in bad list", good.SerializeToString(), [good.component_idx], tier),
            ("salt wrong length", variant(salt=good.salt[:31]), (), tier),
            ("salt commitment mismatch", variant(salt=bytes(32)), (), tier),
            ("pedersen commitment mismatch", variant(pedersen_nonce=(1).to_bytes(32, 'big')), (), tier),
            ("token data outside a CashTokenFusion round", good.SerializeToString(), (), None),
            ("wrong token category", good.SerializeToString(), (), make_token_tier(category=OTHER_CATEGORY)),
        ):
            with self.assertRaises(ValidationError, msg=msg) as cm:
                tt.validate_proof_internal(blob, commitment, all_components, set(bad), FEERATE, use_tier)
            self.assertEqual(cm.exception.args[0], msg)

        salt = bytes(range(32))
        honest = input_component(sats=5000)
        honest.salt_commitment = sha256(salt)
        padded = nested(2, with_unknown_field(honest.input.SerializeToString(), bytes(100)), sha256(salt))
        nonce = 12345
        pt = Protocol.PEDERSEN.commit(tt.component_contrib(pb.Component.FromString(padded), FEERATE), nonce).P_uncompressed
        c = pb.InitialCommitment(salted_component_hash=sha256(salt + padded), amount_commitment=pt, communication_key=PUBKEY)
        p = pb.Proof(component_idx=0, salt=salt, pedersen_nonce=nonce.to_bytes(32, 'big')).SerializeToString()
        self.assertIsNotNone(validation.validate_proof_internal(p, old_pb.InitialCommitment.FromString(c.SerializeToString()),
                                                                [padded], set(), FEERATE))
        with self.assertRaises(ValidationError) as cm:
            tt.validate_proof_internal(p, c, [padded], set(), FEERATE, tier)
        self.assertEqual(cm.exception.args[0], "has extra fields")

        # Out-of-range pedersen_nonce and invalid BlameProof privkey raise ValidationError cleanly.
        from electroncash_plugins.fusion import encrypt, pedersen
        salt_b = sha256(b'nonce_test_salt')
        compser = pb.Component(salt_commitment=sha256(salt_b), blank={}).SerializeToString()
        ped = Protocol.PEDERSEN.commit(0)
        dest_priv, _u, dest_pub = gen_keypair()
        src_commit = pb.InitialCommitment(
            salted_component_hash=sha256(salt_b + compser),
            amount_commitment=ped.P_uncompressed,
            communication_key=dest_pub,
        )
        src_commit_blob = src_commit.SerializeToString()
        dest_commit_blob = pb.InitialCommitment(
            salted_component_hash=sha256(b'dest'),
            amount_commitment=ped.P_uncompressed,
            communication_key=dest_pub,
        ).SerializeToString()

        for bad_nonce, expected in (
            (bytes(32), 'pedersen nonce out of range'),
            (int(pedersen.order).to_bytes(32, 'big'), 'pedersen nonce out of range'),
            (b'\xff' * 32, 'pedersen nonce out of range'),
            (b'\x01', 'pedersen nonce wrong length'),
        ):
            proofblob = pb.Proof(component_idx=0, salt=salt_b, pedersen_nonce=bad_nonce).SerializeToString()
            with self.assertRaises(ValidationError) as cm_t:
                tt.validate_proof_internal(proofblob, src_commit, [compser], set(), FEERATE, tier)
            self.assertEqual(cm_t.exception.args[0], expected)
            with self.assertRaises(ValidationError) as cm_v:
                validation.validate_proof_internal(proofblob, src_commit, [compser], set(), FEERATE)
            self.assertEqual(cm_v.exception.args[0], expected)
            encproof = encrypt.encrypt(proofblob, dest_pub, pad_to_length=80)
            _dec, skey = encrypt.decrypt(encproof, dest_priv)
            blame = pb.Blames.BlameProof(which_proof=0, session_key=skey, blame_reason=expected)
            self.assertEqual(validation.validate_blame(
                blame, encproof, src_commit_blob, dest_commit_blob, [compser], set(), FEERATE,
                validate_proof=lambda pr, cm_, ac, bc, f: tt.validate_proof_internal(pr, cm_, ac, bc, f, tier)),
                expected)

        for bad_priv in (bytes(32), int(pedersen.order).to_bytes(32, 'big')):
            blame_pk = pb.Blames.BlameProof(which_proof=0, privkey=bad_priv, blame_reason='undecryptable')
            with self.assertRaises(ValidationError):
                validation.validate_blame(blame_pk, b'junk', src_commit_blob, dest_commit_blob, [compser], set(), FEERATE)


class FakeElectrumNetwork:
    def __init__(self, utxos_by_scripthash):
        self.utxos = utxos_by_scripthash
        self.requests = []
        self.interface = type('Iface', (), {'_cashtokens_supported': True})()

    def synchronous_get(self, request, timeout=None):
        method, params = request
        self.requests.append((method, list(params), timeout))
        assert method == 'blockchain.scripthash.listunspent'
        items = self.utxos.get(params[0], [])
        return [u for u in items if 'token_data' not in u] if len(params) < 2 else list(items)


class TestBlockchainCheck(unittest.TestCase):
    def token_input(self, **changes):
        inp = pb.InputComponent(prev_txid=bytes.fromhex(LIVE_ITEM['tx_hash'])[::-1], prev_index=1,
                                pubkey=PUBKEY, amount=700)
        inp.token.category = LIVE_CATEGORY
        inp.token.amount = 4906478569
        for k, v in changes.items():
            setattr(inp, k, v)
        return inp

    def plain_input(self):
        return pb.InputComponent(prev_txid=bytes.fromhex(LIVE_ITEM['tx_hash'])[::-1], prev_index=1,
                                 pubkey=PUBKEY, amount=700)

    def test_utxo_verification_and_unreadable_answers(self):
        tt.check_utxo_item(LIVE_ITEM, self.token_input())
        tt.check_utxo_item(dict(LIVE_ITEM, token_data=None), self.plain_input())

        def with_tok(**changes):
            return dict(LIVE_ITEM, token_data=dict(LIVE_ITEM['token_data'], **changes))

        other = self.token_input()
        other.token.category = CATEGORY
        for msg, item, inp in (
            ('not confirmed', dict(LIVE_ITEM, height=0), self.token_input()),
            ('amount mismatch', dict(LIVE_ITEM, value=701), self.token_input()),
            ('token amount mismatch', with_tok(amount="4906478570"), self.token_input()),
            ('token category mismatch', LIVE_ITEM, other),
            ('utxo carries an nft', LIVE_NFT_ITEM, self.token_input(
                prev_txid=bytes.fromhex(LIVE_NFT_ITEM['tx_hash'])[::-1], amount=LIVE_NFT_ITEM['value'])),
            ('utxo carries tokens', LIVE_NFT_ONLY_ITEM, pb.InputComponent(
                prev_txid=bytes.fromhex(LIVE_NFT_ONLY_ITEM['tx_hash'])[::-1], prev_index=0,
                pubkey=PUBKEY, amount=LIVE_NFT_ONLY_ITEM['value'])),
            ('utxo carries tokens', LIVE_ITEM, self.plain_input()),
            ('utxo carries no tokens', dict(LIVE_ITEM, token_data=None), self.token_input()),
        ):
            with self.assertRaises(ValidationError, msg=msg) as cm:
                tt.check_utxo_item(item, inp)
            self.assertEqual(cm.exception.args[0], msg)

        # Malformed token_data raises UnexpectedServerResponse (never ValidationError) for both plain & token claims
        self.assertFalse(issubclass(tt.UnexpectedServerResponse, (ValidationError, FusionError)))
        cat = LIVE_ITEM['token_data']['category']
        for bad_td, reason in (
            ("raw", 'token_data is not an object'),
            ({}, 'token_data has unknown or missing fields'),
            ({"category": cat, "amount": "1", "extra": 1}, 'token_data has unknown or missing fields'),
            ({"category": "zz", "amount": "1"}, 'token_data category cannot be read'),
            ({"category": cat, "amount": True}, 'token_data amount cannot be read'),
            ({"category": cat, "amount": "007"}, 'token_data amount cannot be read'),
            ({"category": cat, "amount": "1", "nft": "bad"}, 'token_data nft cannot be read'),
            ({"category": cat, "amount": "0"}, 'token_data amount is not possible'),
            ({"category": cat, "amount": 2**63}, 'token_data amount is not possible'),
        ):
            for claim in (self.plain_input(), self.token_input()):
                with self.assertRaises(tt.UnexpectedServerResponse) as cm:
                    tt.check_utxo_item(dict(LIVE_ITEM, token_data=bad_td), claim)
                self.assertEqual(cm.exception.args[0], reason)

        # ElectrumX query passes include_tokens (unlike alpha13 which misses token UTXOs on 1.4)
        sh = Address.from_pubkey(PUBKEY).to_scripthash_hex()
        network = FakeElectrumNetwork({sh: [LIVE_ITEM]})
        tt.check_input_electrumx(network, self.token_input())
        self.assertEqual(network.requests[-1][1], [sh, 'include_tokens'])
        alpha13_view = old_pb.InputComponent(prev_txid=bytes.fromhex(LIVE_ITEM['tx_hash'])[::-1], prev_index=1,
                                             pubkey=PUBKEY, amount=700)
        with self.assertRaises(ValidationError):
            validation.check_input_electrumx(network, alpha13_view)
        with self.assertRaises(ValidationError):
            tt.check_input_electrumx(FakeElectrumNetwork({}), self.token_input())

        # Electrum token capability verification requires an active interface and caches per interface.
        class FeatureNet:
            def __init__(self, features, has_interface=True):
                self.features = features
                self.interface = type('Iface', (), {})() if has_interface else None
                self.calls = 0

            def synchronous_get(self, request, timeout=None):
                self.calls += 1
                assert request == ('server.features', [])
                return self.features

        fake_no_attr = type('FakeNet', (), {'synchronous_get': lambda self, r, timeout=None: {}})()
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(fake_no_attr)

        net_none = FeatureNet({'protocol_max': '1.5'}, has_interface=False)
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(net_none)
        self.assertEqual(net_none.calls, 0)

        net_ok = FeatureNet({'cashtokens': True, 'protocol_max': '1.4.2'})
        tt.verify_electrum_token_support(net_ok)
        tt.verify_electrum_token_support(net_ok)
        self.assertEqual(net_ok.calls, 1)

        net_ok.interface = type('Iface', (), {})()
        net_ok.features = {'protocol_max': '1.4.2'}
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(net_ok)
        self.assertEqual(net_ok.calls, 2)
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.verify_electrum_token_support(net_ok)
        self.assertEqual(net_ok.calls, 2)

    def test_electrumx_tx_get_fallback_on_mega_utxo_listunspent_failure(self):
        # When listunspent fails on a mega-UTXO address, check_input_electrumx falls back to O(1) transaction.get
        # and cryptographically binds verbose vout entries to the raw transaction bytes.
        addr = Address.from_pubkey(PUBKEY)
        p2sh_addr = Address.from_P2SH_hash(bytes(range(20)))
        spk_hex = addr.to_script().hex()

        def make_tx_case(outputs, token_datas=None):
            tx = Transaction.from_io(
                [{'prevout_hash': '11' * 32, 'prevout_n': 0, 'sequence': 0xffffffff, 'scriptSig': '00'}],
                outputs, token_datas=token_datas,
            )
            raw_hex = tx.serialize(estimate_size=False)
            txid_b = sha256(sha256(bytes.fromhex(raw_hex)))
            txid_h = txid_b[::-1].hex()
            vouts = []
            for idx, ((_t, dest, val), td) in enumerate(zip(outputs, token_datas or [None] * len(outputs))):
                entry = {'n': idx, 'value': val / 10**8, 'scriptPubKey': {'hex': dest.to_script().hex()}}
                if td is not None:
                    td_obj = {'category': td.id[::-1].hex(), 'amount': str(td.amount)}
                    if td.has_nft():
                        cap = ('minting' if td.is_minting_nft()
                               else ('mutable' if td.is_mutable_nft() else 'none'))
                        td_obj['nft'] = {'capability': cap, 'commitment': td.commitment.hex()}
                    entry['tokenData'] = td_obj
                vouts.append(entry)
            return raw_hex, txid_b, txid_h, vouts

        good_raw, txid_bytes, txid_hex, good_vouts = make_tx_case(
            [(TYPE_ADDRESS, addr, 800), (TYPE_ADDRESS, addr, 50000)],
            [tt.fungible(CATEGORY, 5 * Q), None],
        )
        inp_tok = input_component(sats=800, tok=5 * Q, txid=txid_bytes, index=0).input
        inp_plain = input_component(sats=50000, txid=txid_bytes, index=1).input

        class HeavyAddressNet:
            def __init__(self, vouts, confs=10, raw_hex=None, expect_txid=None):
                self.vouts = vouts
                self.confs = confs
                self.raw_hex = raw_hex
                self.expect_txid = expect_txid or txid_hex
                self.interface = type('Iface', (), {'server': 'heavy.example:50002:s'})()

            def synchronous_get(self, request, timeout=5):
                method, params = request
                if method == 'server.features':
                    return {'protocol_max': '1.5', 'cashtokens': True}
                if method == 'blockchain.scripthash.listunspent':
                    raise RuntimeError('response too large')
                if method == 'blockchain.transaction.get':
                    if params[0] != self.expect_txid:
                        raise RuntimeError('No such mempool or blockchain transaction')
                    res = {'txid': self.expect_txid, 'confirmations': self.confs, 'vout': self.vouts}
                    if self.raw_hex is not None:
                        res['hex'] = self.raw_hex
                    return res
                raise AssertionError(method)

        # Valid tx outputs pass vout+raw validation and re-raise the original listunspent error.
        with self.assertRaises(RuntimeError):
            tt.check_input_electrumx(HeavyAddressNet(good_vouts, raw_hex=good_raw), inp_tok)
        with self.assertRaises(RuntimeError):
            tt.check_input_electrumx(HeavyAddressNet(good_vouts, raw_hex=good_raw), inp_plain)

        raw_sats, tb_sats, th_sats, v_sats = make_tx_case([(TYPE_ADDRESS, addr, 799)], [tt.fungible(CATEGORY, 5 * Q)])
        raw_tamt, tb_tamt, th_tamt, v_tamt = make_tx_case([(TYPE_ADDRESS, addr, 800)], [tt.fungible(CATEGORY, 4 * Q)])
        nft_td = token.OutputData(id=CATEGORY, amount=5 * Q, bitfield=token.Structure.HasAmount | token.Structure.HasNFT)
        raw_nft, tb_nft, th_nft, v_nft = make_tx_case([(TYPE_ADDRESS, addr, 800)], [nft_td])
        raw_spk, tb_spk, th_spk, v_spk = make_tx_case([(TYPE_ADDRESS, p2sh_addr, 800)], [tt.fungible(CATEGORY, 5 * Q)])
        raw_1out, tb_1out, th_1out, v_1out = make_tx_case([(TYPE_ADDRESS, addr, 50000)], [None])

        for bad_vouts, confs, inp, raw_hex, expect_txid, expected in (
            (good_vouts, 0, inp_tok, good_raw, txid_hex, 'not confirmed'),
            (v_sats, 10, input_component(sats=800, tok=5 * Q, txid=tb_sats, index=0).input, raw_sats, th_sats, 'amount mismatch'),
            (v_tamt, 10, input_component(sats=800, tok=5 * Q, txid=tb_tamt, index=0).input, raw_tamt, th_tamt, 'token amount mismatch'),
            (v_nft, 10, input_component(sats=800, tok=5 * Q, txid=tb_nft, index=0).input, raw_nft, th_nft, 'utxo carries an nft'),
            (v_spk, 10, input_component(sats=800, tok=5 * Q, txid=tb_spk, index=0).input, raw_spk, th_spk, 'scriptpubkey mismatch'),
            (v_1out, 10, input_component(sats=50000, txid=tb_1out, index=1).input, raw_1out, th_1out, 'missing or spent'),
        ):
            with self.assertRaises(ValidationError) as cm:
                tt.check_input_electrumx(
                    HeavyAddressNet(bad_vouts, confs=confs, raw_hex=raw_hex, expect_txid=expect_txid), inp)
            self.assertIn(expected, cm.exception.args[0])

        # Contradictory, sparse, malformed, or missing-hex verbose responses raise UnexpectedServerResponse.
        stripped_vouts = [
            {'n': 0, 'value': 0.00000800, 'scriptPubKey': {'hex': spk_hex}},
            {'n': 1, 'value': 0.00050000, 'scriptPubKey': {'hex': spk_hex}},
        ]
        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.check_input_electrumx(HeavyAddressNet(stripped_vouts, confs=10, raw_hex=good_raw), inp_tok)
        for bad_schema, inp in (
            ([], inp_tok),
            ([{'n': 1, 'value': 0.00050000, 'scriptPubKey': {'hex': spk_hex}}], inp_tok),
            ([{'n': 0}], inp_plain),
            ([{'n': 0, 'value': 0.00050000, 'scriptPubKey': {'hex': spk_hex}}], inp_plain),
            (good_vouts, inp_tok),
        ):
            with self.assertRaises(tt.UnexpectedServerResponse):
                tt.check_input_electrumx(HeavyAddressNet(bad_schema, confs=10), inp)

        # Omitted confirmation metadata is indeterminate on a matching raw tx, while raw-output mismatches still blame.
        class OmittedConfNet(HeavyAddressNet):
            def synchronous_get(self, request, timeout=5):
                res = super().synchronous_get(request, timeout=timeout)
                if request[0] == 'blockchain.transaction.get':
                    res.pop('confirmations', None)
                    res.pop('blockhash', None)
                return res

        with self.assertRaises(tt.UnexpectedServerResponse):
            tt.check_input_electrumx(OmittedConfNet(good_vouts, raw_hex=good_raw), inp_tok)
        with self.assertRaisesRegex(ValidationError, 'amount mismatch'):
            tt.check_input_electrumx(
                OmittedConfNet(v_sats, raw_hex=raw_sats, expect_txid=th_sats),
                input_component(sats=800, tok=5 * Q, txid=tb_sats, index=0).input,
            )


class TestTokenRound(unittest.TestCase):
    """End-to-end in-process token round: 6 token members + 1 BCH-only player."""
    NUM = 10
    HOLDINGS = ([37 * Q + 123, 5 * Q + 9], [12 * Q], [2 * Q + 1], [8 * Q], [3 * Q + 77], [20 * Q])
    EXCESS = (12, 700, 12, 12, 345, 12, 50)

    def test_full_in_process_round(self):
        rng = random.Random(2026)
        tier = make_token_tier()
        players = [Player(amounts, [50000 + 1000 * n], 2, tier, rng, excess=self.EXCESS[n])
                   for n, amounts in enumerate(self.HOLDINGS)]
        players.append(Player([], [80000, 20000], 4, tier, rng, excess=self.EXCESS[-1]))
        commit_msgs = [p.commit(self.NUM) for p in players]

        for p, msg in zip(players, commit_msgs):
            validation.check_playercommit(msg, 12, 300000, self.NUM)
            self.assertEqual(unpack_contrib(p.total), (p.excess, 0))

        collected = {blob: tt.check_covert_component(covert(blob), ROUND_PUB, FEERATE, tier)
                     for p in players for blob in p.components}
        master = sorted(collected.items(), key=lambda x: x[1][0])
        all_components = [blob for blob, _ in master]
        contribs = [v[1] for _, v in master]
        total_excess = sum(m.excess_fee for m in commit_msgs)
        self.assertEqual(sum(contribs), total_excess)

        # Any token tampering or non-blank drop breaks the round sum
        for i, blob in enumerate(all_components):
            comp = pb.Component.FromString(blob)
            if comp.WhichOneof('component') == 'output' and comp.output.HasField('token'):
                changed = pb.Component.FromString(blob)
                changed.output.token.amount += 1
                self.assertEqual(unpack_contrib(sum(contribs) - contribs[i]
                                                + tt.component_contrib(changed, FEERATE) - total_excess)[1], -1)
            if comp.WhichOneof('component') != 'blank':
                self.assertNotEqual(sum(contribs) - contribs[i], total_excess)

        summary = tt.summarize_components(all_components, tier)
        self.assertEqual(summary.token_in, summary.token_out)
        self.assertTrue(tt.round_floor_ok(summary, tier))
        for p in players:
            tt.check_before_signing(all_components, list(p.components), tier, len(players) * self.NUM)

        session_hash = tt.calc_initial_hash(tt.VERSION, 10000, b'covert.example.org', 8777, False, 1700000000, tier)
        tx, _ = tt.tx_from_components(all_components, session_hash, tier)
        keys = {k: v for p in players for k, v in p.keys.items()}
        for i, inp in enumerate(tx.inputs()):
            pubkey = bytes.fromhex(inp['pubkeys'][0])
            sighash = tt.tx_sighash(tx, i, tier, use_cache=True)
            sig = schnorr.sign(keys[pubkey], sighash)
            self.assertTrue(schnorr.verify(pubkey, sig, sighash))
            inp['signatures'] = [sig.hex() + f'{tt.sighash_type(tier):02x}']
        self.assertTrue(tx.is_complete())

        again = Transaction(tx.serialize())
        self.assertEqual(sum(td.amount for td in again.token_datas() if td is not None), summary.token_in)
        self.assertEqual({v for (_t, _d, v), td in zip(again.outputs(), again.token_datas()) if td is not None},
                         {tier.output_value})
        self.assertEqual(tt.parse_fusion_op_return(again.outputs()[0][1].script), (session_hash, Q))
        fee = sum(inp['value'] for inp in tx.inputs()) - sum(v for _t, _d, v in again.outputs())
        self.assertGreaterEqual(fee, len(bytes.fromhex(tx.serialize())))


if __name__ == '__main__':
    unittest.main()
