#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Tests for token_client.py (planning, safety checks, scripted & real server interaction)."""

import random
import socket
import threading
import time
import unittest
from unittest.mock import Mock, patch

from electroncash_plugins.fusion import fusion as client
from electroncash_plugins.fusion import fusion_token_pb2 as token_pb
from electroncash_plugins.fusion import token_client
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion.comms import recv_pb
from electroncash_plugins.fusion.connection import Connection
from electroncash_plugins.fusion.util import FusionError, gen_keypair, sha256
from . import wallets as W
from .scripted import (CATEGORY, OTHER_CATEGORY, Q, TOKEN_TIER_A, TOKEN_TIER_B, TOKEN_TIER_C,
                       token_tier)


class TestQuantaPoolsAndCoins(W.ClientCase):

    def test_quanta_pools_and_coin_filtering(self):
        def tiers(*qs, max_units=100):
            return {q: token_tier(CATEGORY, q, max_units=max_units) for q in qs}

        ladder = tiers(1, 2, 5, 10, 20, 50, 100, 200, 500, 1000)
        self.assertEqual(token_client.choose_quanta([100], ladder), [2, 5, 10, 20])
        self.assertEqual(token_client.choose_quanta([9, 9, 9], tiers(1, 5)), [1])  # per-coin floor
        self.assertEqual(token_client.choose_quanta([50, 7], tiers(1, 5, 10)), [1, 5])  # every coin >= quantum
        self.assertEqual(token_client.choose_quanta([100], tiers(1, 30)), [1])  # tie goes to finer
        self.assertEqual(token_client.choose_quanta([4], tiers(5, 10)), [])
        # Upper boundary stays below deterministic [max_units]*5 ceiling (max_safe_units = 3/4 * 5 * max_units).
        self.assertEqual(token_client.choose_quanta([8], tiers(1, max_units=2)), [])
        self.assertEqual(token_client.choose_quanta([7], tiers(1, max_units=2)), [1])
        self.assertEqual(token_client.choose_quanta([76], tiers(1, max_units=20)), [])
        self.assertEqual(token_client.choose_quanta([75], tiers(1, max_units=20)), [1])
        many = tiers(*range(10, 30), max_units=100)
        self.assertEqual(len(token_client.choose_quanta([500], many)), tt.MAX_SELECTED_QUANTA)

        status = token_pb.TierStatusUpdate.TokenTierStatus
        reg = {(10000, Q), (12000, Q), (10000, 5 * Q)}
        self.assertEqual(token_client.describe_pools([], reg), ('0% full (0 of 3 pools)', None))
        self.assertEqual(token_client.describe_pools([status(tier=10000, quantum=Q, players=5, min_players=8)], reg),
                         ('62% full (1 of 3 pools)', None))
        self.assertEqual(token_client.describe_pools([status(tier=10000, quantum=Q, players=8, min_players=8)], reg),
                         ('Starting soon (1 of 3 pools)', None))
        self.assertEqual(token_client.describe_pools([status(tier=10000, quantum=Q, players=9, min_players=8, time_remaining=40),
                                                      status(tier=12000, quantum=Q, players=8, min_players=8, time_remaining=7)], reg),
                         ('Starting in 7s (2 of 3 pools)', 7))
        with self.assertRaises(FusionError):
            token_client.describe_pools([status(tier=15000, quantum=Q, players=1, min_players=8)], reg)

        for kwargs in (dict(tokens=7, category=OTHER_CATEGORY), dict(nft=b''), dict(tokens=5 * Q, nft=b'\x01')):
            w = self.wallet()
            self.chain.fund(w, w.get_receiving_addresses()[5], 1000, **kwargs)
            f = self.fusion(w)
            with self.assertRaises(FusionError):
                f.add_coins_from_wallet(w, None, W.fusion_coins(w))
            self.assertEqual((f.coins, len(w.frozen_coins_tmp)), ({}, 0))

        w = self.wallet()
        coins = W.fusion_coins(w)
        coins[-1]['slp_token'] = ('slp', 5)
        with self.assertRaises(FusionError):
            self.fusion(w).add_coins_from_wallet(w, None, coins)

        priv, _u, pub = gen_keypair()
        f = self.fusion(self.wallet(tokens=(), bch_coins=()))
        f.add_token_coins({('aa' * 32, 0): (pub, 800, 5 * Q), ('bb' * 32, 1): (pub, 70000, 0)}, {pub.hex(): (priv, True)})
        self.assertEqual(f.token_amounts, {('aa' * 32, 0): 5 * Q})


class TestPlanningAndSafety(W.ClientCase):

    def check_plan(self, fusion, tier, plan):
        token_inputs = sorted(fusion.token_amounts.values())
        fused, remainders = list(plan.fused), list(plan.remainders)
        tt.check_own_tokens(token_inputs, fused + remainders, tier)
        sum_in = sum(sats for _pub, sats in fusion.coins.values())
        fees = (141 * len(fusion.coins) + 34 * len(plan.plain)
                + sum(token_client.token_output_fee(CATEGORY, a, 1000) for a in fused + remainders))
        self.assertEqual(sum_in, sum(plan.plain) + tier.output_value * len(fused + remainders) + fees + plan.excess_fee)
        self.assertGreaterEqual(len(plan.plain), token_client.MIN_PLAIN_OUTPUTS)
        self.assertLessEqual(len(fusion.coins) + len(plan.plain) + len(fused) + len(remainders),
                             min(fusion.num_components, client.MAX_COMPONENTS))

    def test_plan_outputs_bounds_fuzz_slot_budget_and_guards(self):
        # Fee fuzz respects tier-aware base fuzz (max(1000, output_value+200, spread)) and scales with scale // 1_000
        fusion = self.greeted(self.wallet(bch_coins=(5_000_000_000, 5_000_000_000)),
                              tiers=(0, -100, 10_000, 1_000_000, 3_300_000, 10_000_000, 33_000_000))
        asked = []
        plans = fusion.plan_outputs(TOKEN_TIER_A, random.Random(5), randbelow=lambda n: asked.append(n) or 0)
        cap = client.MAX_EXCESS_FEE - 12
        # scale <= 0 skipped; 10k->1200, 1M->1200, 3.3M->3300, 10M->cap, 33M->cap
        self.assertEqual(asked, [1201, 1201, 3301, cap + 1, cap + 1])
        self.assertNotIn(0, plans)
        self.assertNotIn(-100, plans)

        # Higher output_value or wider input spread raises base fee fuzz accordingly
        wide_tier = token_tier(CATEGORY, Q, output_value=1800, min_input_value=650, max_input_value=2000)
        asked_wide = []
        fusion.plan_outputs(wide_tier, random.Random(5), randbelow=lambda n: asked_wide.append(n) or 0)
        self.assertEqual(asked_wide[0], 2001)

        # Low num_components (e.g. 17) caps fused outputs via max_outputs instead of failing
        w = self.wallet(tokens=((10 * Q + 1, 800), (10 * Q + 2, 800)),
                        bch_coins=(30000, 30000, 30000, 30000, 30000, 30000, 30000))
        # 9 inputs + 2 remainders + 4 min_plain = 15 -> leaves max_fused = 2 for num_components = 17
        tight_comp = self.greeted(w, num_components=17)
        plans = tight_comp.plan_outputs(TOKEN_TIER_A, random.Random(7))
        self.assertTrue(plans)
        for plan in plans.values():
            self.assertLessEqual(len(plan.fused), 2)
            self.check_plan(tight_comp, TOKEN_TIER_A, plan)

        # Out-of-range token sats, too few sats, or impossible slot budget -> {}
        self.assertEqual(self.greeted(self.wallet(tokens=((5 * Q, 649),))).plan_outputs(TOKEN_TIER_A, random.Random(1)), {})
        self.assertEqual(self.greeted(self.wallet(bch_coins=(30000,))).plan_outputs(TOKEN_TIER_A, random.Random(1)), {})
        self.assertEqual(self.greeted(w, num_components=11).plan_outputs(TOKEN_TIER_A, random.Random(1)), {})

        # Randomized plan invariant check
        for seed in range(5):
            rng = random.Random(seed)
            holding = [(rng.randrange(5, 60) * Q + rng.choice((0, 3, Q - 1)), rng.choice((650, 1000, 1500)))
                       for _ in range(rng.choice((1, 2)))]
            bch_coins = [rng.randrange(60000, 160000) for _ in range(rng.choice((2, 3)))]
            f = self.greeted(self.wallet(tokens=holding, bch_coins=bch_coins))
            p = f.plan_outputs(TOKEN_TIER_A, rng, randbelow=rng.randrange)
            self.assertTrue(p)
            for plan in p.values():
                self.check_plan(f, TOKEN_TIER_A, plan)

    def test_allocate_outputs_funds_recheck_and_own_token_guards(self):
        # Ineligible preferred quantum does not hide a fallback eligible quantum.
        eligible = token_tier(quantum=1000, min_input_value=650, max_units=20)
        preferred = token_tier(quantum=100, min_input_value=900, max_units=20)
        pref_f = self.greeted(self.wallet(tokens=((3000, 800),)), token_tiers=(eligible, preferred))
        self.patch(pref_f, 'plan_outputs', lambda tier, rng: {10000: 'plan'})
        pref_f.allocate_outputs()
        self.assertEqual(pref_f.token_tier_quanta, [1000])

        # Empty plans triggers on_no_plan callback once, whereas a random draw miss skips backoff.
        missed = []
        no_plan_f = self.greeted(self.wallet(bch_coins=(30000,)))
        no_plan_f.on_no_plan = lambda: missed.append(True)
        no_plan_f.allocate_outputs()
        self.assertEqual((no_plan_f.plans, missed), ({}, [True]))

        missed.clear()
        stoch_f = self.greeted(self.wallet())
        stoch_f.on_no_plan = lambda: missed.append(True)
        orig_rand = token_client.random_outputs_for_tier
        token_client.random_outputs_for_tier = lambda *a, **kw: None
        try:
            stoch_f.allocate_outputs()
        finally:
            token_client.random_outputs_for_tier = orig_rand
        self.assertEqual((stoch_f.plans, missed), ({}, []))
        self.assertTrue(stoch_f._plan_had_feasible_tier)

        # Tier intersection and disjoint fallback.
        fusion = self.greeted(self.wallet(tokens=((30 * Q, 800),)), token_tiers=(TOKEN_TIER_A, TOKEN_TIER_B))
        plans = {Q: {10000: 'a', 12000: 'b'}, 5 * Q: {12000: 'd', 15000: 'e'}}
        orig_plan = token_client.TokenFusion.plan_outputs
        token_client.TokenFusion.plan_outputs = lambda f, t, rng: plans[t.quantum]
        try:
            fusion.allocate_outputs()
            self.assertEqual((fusion.token_tier_quanta, fusion.bch_tiers), ([Q, 5 * Q], [12000]))
            plans = {Q: {10000: 'a', 18000: 'b'}, 5 * Q: {12000: 'd', 15000: 'e'}}
            fusion.allocate_outputs()
            self.assertEqual((fusion.token_tier_quanta, fusion.bch_tiers), ([Q], [10000, 18000]))
        finally:
            token_client.TokenFusion.plan_outputs = orig_plan

        with self.assertRaises(FusionError):
            self.greeted(self.wallet(tokens=())).allocate_outputs()
        with self.assertRaises(FusionError):
            self.greeted(self.wallet(tokens=((5 * Q, 800),) * 4)).allocate_outputs()

        # funds_recheck and gen_components own-token shape guards.
        w = self.wallet(tokens=((5 * Q + 3, 800), (2 * Q + 4, 1500)))
        fusion_r = self.greeted(w)
        fusion_r.allocate_outputs()
        fusion_r.token_tier, fusion_r.tier = TOKEN_TIER_A, 10000
        plan = fusion_r.plans[10000, Q]
        amounts = plan.fused + plan.remainders
        addrs = w.reserve_change_addresses(len(plan.plain) + len(amounts), temporary=True)
        fusion_r.outputs = list(zip(plan.plain + (1000,) * len(amounts), addrs))
        fusion_r.output_tokens = [0] * len(plan.plain) + list(amounts)
        fusion_r.safety_excess_fee = plan.excess_fee
        fusion_r.funds_recheck()

        orig_tok = list(fusion_r.output_tokens)
        fusion_r.output_tokens[-1] += 1
        with self.assertRaises(RuntimeError):
            fusion_r.funds_recheck()
        fusion_r.output_tokens = orig_tok

        first = len(plan.plain) + len(plan.fused)
        fusion_r.output_tokens[first] = 7
        del fusion_r.output_tokens[first + 1]
        sats, _a = fusion_r.outputs.pop()
        fusion_r.outputs[0] = (fusion_r.outputs[0][0] + sats + token_client.token_output_fee(CATEGORY, 4, 1000),
                               fusion_r.outputs[0][1])
        fusion_r.funds_recheck()
        with self.assertRaises(FusionError) as cm:
            fusion_r.gen_components(23 - len(fusion_r.inputs) - len(fusion_r.outputs))
        self.assertEqual(str(cm.exception), 'My token remainders do not match my token inputs.')


class ScriptedServer(threading.Thread):
    def __init__(self, hello, script=None):
        super().__init__(daemon=True)
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.hello, self.script = hello, script
        self.client_hello = self.join_pools = self.error = None

    def send(self, conn, **message):
        conn.send_message(token_pb.ServerMessage(**message).SerializeToString(), timeout=5)

    def run(self):
        try:
            sock, _ = self.listener.accept()
            conn = Connection(sock, 10)
            try:
                self.client_hello, _ = recv_pb(conn, token_pb.ClientMessage, 'clienthello', timeout=10)
                self.send(conn, serverhello=self.hello)
                if self.script is not None:
                    self.join_pools, _ = recv_pb(conn, token_pb.ClientMessage, 'joinpools', timeout=10)
                    self.script(self, conn)
                    time.sleep(0.2)
            finally:
                conn.close()
        except Exception as e:
            self.error = e
        finally:
            self.listener.close()


def hello(token_tiers=(TOKEN_TIER_A,), **changes):
    fields = dict(num_components=23, component_feerate=1000, min_excess_fee=12, max_excess_fee=300000,
                  tiers=[10000, 12000], token_tiers=list(token_tiers))
    fields.update(changes)
    return token_pb.ServerHello(**fields)


def begin(token_tier=TOKEN_TIER_A, tier=10000, **changes):
    fields = dict(tier=tier, covert_domain=b'127.0.0.1', covert_port=1, server_time=round(time.time()),
                  token_tier=token_tier)
    fields.update(changes)
    return token_pb.FusionBegin(**fields)


class TestAgainstServers(W.ClientCase):

    def run_against(self, server_hello, script=None, wallet=None, category=CATEGORY, inactive_timeout=600):
        srv = ScriptedServer(server_hello, script)
        srv.start()
        wallet = wallet or self.wallet()
        fusion = self.fusion(wallet, srv.port, category, chooser=lambda f, ts_: f.add_coins_from_wallet(
            wallet, None, [c for c in W.fusion_coins(wallet) if c['token_data'] is None or c['token_data'].id == f.category]))
        fusion.start(inactive_timeout=inactive_timeout)
        fusion.join(30)
        srv.join(10)
        self.assertEqual(len(wallet.frozen_coins_tmp), 0)
        return fusion, srv

    def test_server_hello_caps_validation_and_protocol_rejections(self):
        # Tag isolation (uncorrelated with plain wallet.cashfusion_tag) and no donation address hijack.
        wallet = self.wallet()
        fusion, srv = self.run_against(hello(donation_address='bitcoincash:evil'), lambda s, c: None, wallet=wallet)
        self.assertEqual(srv.client_hello.version, b'alpha13-token1')
        self.assertEqual(fusion.recorder.donation_address, [])
        tag = srv.join_pools.tags[0].id
        self.assertEqual(srv.join_pools.tags[0].limit, 1)
        self.assertEqual(len(tag), 20)
        self.assertNotEqual(tag, wallet.cashfusion_tag)
        self.assertNotEqual(tag, sha256(wallet.cashfusion_tag + CATEGORY)[:20])
        self.assertTrue(hasattr(wallet, '_cashtokenfusion_tag_secret'))

        # Reject invalid ServerHello configs, feerates, TierStatusUpdate, and unannounced FusionBegin.
        for bad_hello, reason in (
            (hello(token_tiers=(token_tier(CATEGORY, Q, min_token_inputs=5),)), 'bad CashTokenFusion floors'),
            (hello(token_tiers=(TOKEN_TIER_A, token_tier(CATEGORY, Q, max_units=7))),
             'duplicate CashTokenFusion category and quantum'),
            (hello(num_components=41), 'bad config on server: num_components'),
            (hello(token_tiers=(TOKEN_TIER_C,)), 'this server does not support this token'),
            (hello(tiers=list(range(10000, 10000 + tt.MAX_SERVER_BCH_TIERS + 1))), 'bad config on server: too many tiers'),
            (hello(component_feerate=0), 'bad config on server: component feerate out of range'),
            (hello(component_feerate=999), 'bad config on server: component feerate out of range'),
            (hello(component_feerate=2001), 'bad config on server: component feerate out of range'),
        ):
            fusion, _ = self.run_against(bad_hello, lambda s, c: None)
            self.assertEqual(fusion.status, ('failed', reason))

        status = token_pb.TierStatusUpdate.TokenTierStatus
        for update, reason in (
            (token_pb.TierStatusUpdate(token_tier_statuses=[status(tier=15000, quantum=Q, players=1, min_players=8)]),
             'server reported status on a CashTokenFusion pool we are not registered for'),
            (token_pb.TierStatusUpdate(statuses={
                10000: token_pb.TierStatusUpdate.TierStatus(players=1, min_players=8)}),
             'server reported status on a non-CashTokenFusion pool'),
        ):
            fusion, _ = self.run_against(hello(), lambda s, c, u=update: s.send(c, tierstatusupdate=u))
            self.assertEqual(fusion.status, ('failed', reason))

        changed = token_tier(CATEGORY, Q, min_token_inputs=7)
        for msg, reason in (
            (begin(token_tier=None), 'the server started a round without CashTokenFusion parameters'),
            (begin(token_tier=changed), 'the server started a round with unannounced CashTokenFusion parameters'),
            (begin(tier=15000), 'the server started a fusion in a pool I did not register for'),
        ):
            fusion, _ = self.run_against(hello(), lambda s, c, m=msg: s.send(c, fusionbegin=m))
            self.assertEqual(fusion.status, ('failed', reason))

        # group_server_tiers caps and commitment count checks.
        for bad_tiers in (
            [token_tier(sha256(bytes([i // 256, i % 256])), Q) for i in range(tt.MAX_SERVER_TOKEN_TIERS + 1)],
            [token_tier(sha256(bytes([i, 1])), Q) for i in range(tt.MAX_SERVER_TOKEN_CATEGORIES + 1)],
            [token_tier(CATEGORY, q) for q in range(1, tt.MAX_QUANTA_PER_CATEGORY + 2)],
        ):
            with self.assertRaises(FusionError):
                token_client.group_server_tiers(bad_tiers)

        f = self.fusion(self.wallet())
        with self.assertRaises(FusionError):
            f.check_commitments([b'c'] * 24, [b'c'] * 23)
        with self.assertRaises(FusionError):
            f.check_commitments([b'c'] * (2 * 23), [b'c'] * 23)
        f.check_commitments([b'c'] * (6 * 23), [b'c'] * 23)

    def test_wildcard_joins_tor_isolation_identity_and_wait_timeout(self):
        # Concrete and wildcard joins materialize the concrete category, rejecting wildcard in FusionBegin.
        wildcard = token_tier(tt.WILDCARD_CATEGORY, Q)
        self.assertEqual(list(token_client.group_server_tiers([wildcard])), [tt.WILDCARD_HEX])
        for tier in (TOKEN_TIER_A, wildcard):
            ready = threading.Event()

            def send_begin_and_hold(s, c, ev=ready):
                s.send(c, fusionbegin=begin(covert_port=9))
                ev.wait(20)

            srv = ScriptedServer(hello((tier,)), send_begin_and_hold)
            srv.start()
            w = self.wallet()
            f = self.fusion(w, srv.port, chooser=lambda f, ts: f.add_coins_from_wallet(w, None, W.fusion_coins(w)))
            f.start(inactive_timeout=600)
            try:
                self.wait_until(lambda: f.status[0] == 'running', 'did not start fusion')
                self.assertEqual(f.token_tier, TOKEN_TIER_A)
                f.funds_recheck()
            finally:
                f.stop('done')
                ready.set()
                f.join(30)
                srv.join(10)
            self.assertFalse(w.frozen_coins_tmp)
        bad, _ = self.run_against(hello((wildcard,)), lambda s, c: s.send(c, fusionbegin=begin(token_tier=wildcard)))
        self.assertEqual(bad.status, ('failed', 'the server started a round with unannounced CashTokenFusion parameters'))

        # Discovery and round connections use distinct Tor circuit credentials (bypassed for localhost).
        connect = Mock()
        connect.return_value.recv_message.return_value = token_pb.ServerMessage(serverhello=hello()).SerializeToString()
        with patch.object(token_client, 'open_connection', connect):
            remote = token_client.TokenFusion(W.Recorder(), self.wallet(), 'tokens.example', 8789, True,
                                              '127.0.0.1', 9050, CATEGORY)
            for _ in range(2):
                token_client.fetch_server_tiers('tokens.example', 8789, ssl=True, tor_host='127.0.0.1', tor_port=9050)
                remote.open_server_connection()
            usernames = set()
            for call, kind in zip(connect.call_args_list, ('hello', 'main') * 2):
                self.assertEqual(call.args, ('tokens.example', 8789))
                opts = call.kwargs['socks_opts']
                self.assertTrue(opts['proxy_username'].startswith(f'CTF_{kind}_'))
                self.assertEqual(opts['proxy_username'], opts['proxy_password'])
                usernames.add(opts['proxy_username'])
            self.assertEqual(len(usernames), 4)
            remote.server_host = '127.0.0.1'
            remote.open_server_connection()
            self.assertIsNone(connect.call_args.kwargs['socks_opts'])

        # Plain Fusion refuses CashTokens genesis identity outputs.
        w_id = self.wallet(tokens=(), bch_coins=())
        _cat, identity, _minted = self.chain.fund_genesis(w_id, w_id.get_receiving_addresses()[0],
                                                          w_id.get_receiving_addresses()[1], 1000)
        id_coin = [c for c in w_id.get_utxos() if (c['prevout_hash'], c['prevout_n']) == identity]
        plain_f = client.Fusion(W.Recorder(), w_id, '127.0.0.1', 8787, False, None, None)
        with self.assertRaises(FusionError) as cm:
            plain_f.add_coins_from_wallet(w_id, None, id_coin)
        self.assertIn('identity', cm.exception.args[0].lower())
        self.assertEqual((plain_f.coins, len(w_id.frozen_coins_tmp)), ({}, 0))

        # Hard wait timeout triggers even if the server keeps reporting a countdown.
        status = token_pb.TierStatusUpdate.TokenTierStatus
        with self.assertRaises(FusionError):
            token_client.describe_pools([status(tier=10000, quantum=Q, players=8, min_players=8,
                                                time_remaining=token_client.MAX_REPORTED_WAIT + 1)], {(10000, Q)})

        def stall_with_countdown(s, c):
            ts_msg = token_pb.TierStatusUpdate(
                token_tier_statuses=[status(tier=10000, quantum=Q, players=8, min_players=8, time_remaining=30)])
            for _ in range(10):
                try:
                    s.send(c, tierstatusupdate=ts_msg)
                    time.sleep(0.05)
                except Exception:
                    break

        self.patch(token_client, 'HARD_WAIT_GRACE', 0.1)
        f_stall, _ = self.run_against(hello(), stall_with_countdown, inactive_timeout=0.05)
        self.assertEqual(f_stall.status, ('failed', 'stopping due to waiting timeout'))


if __name__ == '__main__':
    unittest.main()
