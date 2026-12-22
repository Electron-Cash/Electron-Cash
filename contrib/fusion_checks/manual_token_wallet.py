#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Tests for token_wallet.py and FusionPlugin token integration (including 7-wallet live round)."""

import json
import os
import random
import tempfile
import time
import unittest
from unittest import mock

from electroncash import Transaction, networks, token
from electroncash.address import Address
from electroncash.transaction import TYPE_ADDRESS
from electroncash.simple_config import SimpleConfig
from electroncash.util import InvalidPassword

from electroncash.wallet import TokenSendSpec

from electroncash_plugins.fusion import token_client
from electroncash_plugins.fusion import token_wallet
from electroncash_plugins.fusion import token_server
from electroncash_plugins.fusion import plugin as fusion_plugin
from electroncash_plugins.fusion import server
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion.fusion import MAX_FEE
from . import wallets as W
from .scripted import (CATEGORY, OTHER_CATEGORY, Q, TOKEN_TIER_A, TOKEN_TIER_B, TOKEN_TIER_C,
                       TokenMember, token_input, token_output, token_tier)

HEX, OTHER_HEX = W.HEX, W.OTHER_HEX


class TestSettingsCoinsAndJson(unittest.TestCase):
    def setUp(self):
        self.chain = W.WalletChain()
        self.wallet = self.chain.new_wallet(self)
        self.addresses = self.wallet.get_receiving_addresses()

    def outpoints(self, coins):
        return {(c['prevout_hash'], c['prevout_n']) for c in coins}

    def test_settings_json_and_token_coin_identity_filtering(self):
        user_dir = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, user_dir)
        config = SimpleConfig({'electron_cash_path': user_dir})
        self.addCleanup(lambda: [os.remove(os.path.join(user_dir, n)) for n in os.listdir(user_dir)])
        self.assertEqual(token_wallet.get_server(config), token_wallet.MAINNET_SERVER)
        self.assertEqual(token_wallet.default_server(), token_wallet.MAINNET_SERVER)
        self.assertEqual(token_wallet.server_list(),
                         [token_wallet.MAINNET_SERVER, token_wallet.LOCAL_SERVER])
        with mock.patch.object(networks, 'net', networks.ChipNet):
            self.assertEqual(token_wallet.get_server(config), token_wallet.CHIPNET_SERVER)
            self.assertEqual(token_wallet.default_server(), token_wallet.CHIPNET_SERVER)
            self.assertEqual(token_wallet.server_list(),
                             [token_wallet.CHIPNET_SERVER, token_wallet.LOCAL_SERVER])
        with mock.patch.object(networks, 'net', networks.TestNet4):
            self.assertEqual(token_wallet.get_server(config), token_wallet.LOCAL_SERVER)
            self.assertEqual(token_wallet.default_server(), token_wallet.LOCAL_SERVER)
            self.assertEqual(token_wallet.server_list(), [token_wallet.LOCAL_SERVER])
        token_wallet.set_server(config, 'tokens.example', 8788, True)
        self.assertEqual(token_wallet.get_server(config), ('tokens.example', 8788, True))
        token_wallet.set_server(config, '', 8788)
        self.assertIsNone(token_wallet.get_server(config))
        token_wallet.reset_server(config)
        self.assertEqual(token_wallet.get_server(config), token_wallet.default_server())
        for bad in (['h', 0, False], ['h', 65536, False], ['h', True, False], 'h:1'):
            config.set_key(token_wallet.SERVER_KEY, bad)
            self.assertIsNone(token_wallet.get_server(config))

        token_wallet.set_categories(self.wallet, [OTHER_HEX, HEX.upper(), HEX])
        self.assertEqual(token_wallet.get_categories(self.wallet), sorted([HEX, OTHER_HEX]))
        self.wallet.storage.put(token_wallet.CATEGORIES_KEY, [HEX, 'junk', 5])
        self.assertEqual(token_wallet.get_categories(self.wallet), [HEX])

        for local in ('localhost', '127.0.0.1', '127.0.0.2', '::1', '[::1]', '::ffff:127.0.0.1'):
            self.assertTrue(token_wallet.is_local_host(local))
        for remote in ('tokens.example', '192.168.1.1', '0.0.0.0', ''):
            self.assertFalse(token_wallet.is_local_host(remote))

        self.assertEqual(token_wallet.get_fuse_depth(self.wallet), 1)
        token_wallet.set_fuse_depth(self.wallet, 3)
        self.assertEqual(token_wallet.get_fuse_depth(self.wallet), 3)
        token_wallet.set_fuse_depth(self.wallet, 99)
        self.assertEqual(token_wallet.get_fuse_depth(self.wallet), token_wallet.MAX_FUSE_DEPTH)
        token_wallet.set_fuse_depth(self.wallet, 0)
        self.assertEqual(token_wallet.get_fuse_depth(self.wallet), 1)
        with self.assertRaises(ValueError):
            token_wallet.set_fuse_depth(self.wallet, True)
        self.wallet.storage.put(token_wallet.FUSE_DEPTH_KEY, True)
        self.assertEqual(token_wallet.get_fuse_depth(self.wallet), 1)

        tiers = token_wallet.token_tiers_from_json(json.dumps([
            {"category": HEX, "quantum": 100000},
            {"category": OTHER_HEX, "quantum": 500000, "max_units": 10, "output_value": 900,
             "min_token_inputs": 6, "min_fused_outputs": 12, "min_input_value": 700, "max_input_value": 1200},
            {"category": "*", "quantum": 1000}]))
        self.assertEqual((tiers[0].max_units, tiers[0].output_value, tiers[0].min_token_inputs,
                          tiers[0].min_fused_outputs, tiers[0].min_input_value, tiers[0].max_input_value),
                         (20, 1000, 6, 12, 650, 1500))
        self.assertEqual((tiers[1].category, tiers[1].max_units, tiers[1].output_value), (OTHER_CATEGORY, 10, 900))
        self.assertEqual((tiers[2].category, tiers[2].quantum), (tt.WILDCARD_CATEGORY, 1000))
        good = {"category": HEX, "quantum": 100000}
        for bad_json in ('{', json.dumps(good), json.dumps([dict(good, extra=1)]),
                         json.dumps([dict(good, category='abcd')]), json.dumps([dict(good, category='00' * 32)]),
                         json.dumps([dict(good, quantum=True)]),
                         json.dumps([dict(good, quantum=0)]), json.dumps([good, dict(good, max_units=3)]),
                         json.dumps([{"category": HEX, "quantum": q} for q in range(1, tt.MAX_QUANTA_PER_CATEGORY + 2)]),
                         json.dumps([{"category": ('%064x' % (i + 1)), "quantum": 1}
                                     for i in range(tt.MAX_SERVER_TOKEN_CATEGORIES + 1)])):
            with self.assertRaises(ValueError):
                token_wallet.token_tiers_from_json(bad_json)

        # Token coin filtering, genesis identity protection, and address-level cleanliness.
        def fund(n, *a, **kw):
            return self.chain.fund(self.wallet, self.addresses[n], *a, **kw)

        mine = fund(0, 800, 5 * Q)
        second = fund(1, 1000, 2 * Q)
        other = fund(2, 800, 700, OTHER_CATEGORY)
        bch = fund(3, 90000)
        fund(4, 1000, nft=b'')
        fund(5, 1000, 9 * Q, nft=b'\x07')
        fund(6, 800, 3 * Q, height=0)
        frozen = fund(7, 800, 4 * Q)
        self.wallet.set_frozen_coin_state(['%s:%d' % frozen], True)
        self.assertEqual(self.outpoints(token_wallet.token_coins(self.wallet)), {mine, second, other})
        self.assertEqual(self.outpoints(token_wallet.token_coins(self.wallet, CATEGORY)), {mine, second})

        category, identity, minted = self.chain.fund_genesis(self.wallet, self.addresses[8], self.addresses[9], 1000)
        self.assertEqual(token_wallet.identity_outpoints(self.wallet), {identity})
        self.assertIn(minted, self.outpoints(token_wallet.token_coins(self.wallet, category)))
        from electroncash_plugins.fusion.plugin import select_coins
        manager = token_wallet.TokenFusing(type('Plugin', (), {'config': None, 'lock': None})())
        self.assertNotIn(identity, self.outpoints(c for _a, cs in select_coins(self.wallet)[0] for c in cs))
        self.assertEqual(self.outpoints(c for _a, cs in manager.bch_buckets(self.wallet) for c in cs), {bch})

        # Dropped spend of identity restores the original outpoint, which stays protected in both BCH and token fusion.
        id_coin, = [c for c in self.wallet.get_utxos() if (c['prevout_hash'], c['prevout_n']) == identity]
        self.wallet.add_input_info(id_coin)
        move = Transaction.from_io([id_coin], [(TYPE_ADDRESS, self.addresses[10], id_coin['value'] - 1000)])
        move.inputs()[0]['signatures'] = ['00' * 64 + '41']
        move = Transaction(move.serialize())
        before = {a: list(self.wallet.get_address_history(a)) for a in (self.addresses[8], self.addresses[10])}
        self.wallet.receive_tx_callback(move.txid(), move, 0)
        for a, h in before.items():
            self.wallet.receive_history_callback(a, h + [(move.txid(), 0)], {})
        for a, h in before.items():
            self.wallet.receive_history_callback(a, h, {})
        self.assertEqual(token_wallet.identity_outpoints(self.wallet), {identity, (move.txid(), 0)})
        self.assertNotIn(identity, self.outpoints(c for _a, cs in select_coins(self.wallet)[0] for c in cs))
        self.assertEqual(self.outpoints(c for _a, cs in manager.bch_buckets(self.wallet) for c in cs), {bch})

        dirty_nft_addr = self.addresses[11]
        tok_nft = self.chain.fund(self.wallet, dirty_nft_addr, 800, 5 * Q)
        spam_nft = self.chain.fund(self.wallet, dirty_nft_addr, 1000, nft=b'\x01')
        dirty_cat_addr = self.addresses[12]
        tok_cat = self.chain.fund(self.wallet, dirty_cat_addr, 800, 5 * Q, CATEGORY)
        spam_cat = self.chain.fund(self.wallet, dirty_cat_addr, 800, 500, OTHER_CATEGORY)
        dirty_unconf_addr = self.addresses[13]
        self.chain.fund(self.wallet, dirty_unconf_addr, 800, 5 * Q)
        self.chain.fund(self.wallet, dirty_unconf_addr, 1000, height=0)
        dirty_frozen_same = self.addresses[14]
        self.chain.fund(self.wallet, dirty_frozen_same, 800, 5 * Q)
        frz_same = self.chain.fund(self.wallet, dirty_frozen_same, 800, 2 * Q)
        self.wallet.set_frozen_coin_state(['%s:%d' % frz_same], True)
        self.assertEqual(self.outpoints(token_wallet.token_coins(self.wallet, CATEGORY)), {mine, second})
        self.wallet.set_frozen_coin_state(['%s:%d' % spam_nft, '%s:%d' % spam_cat], True)
        dust_addr = self.addresses[15]
        tok_dust = self.chain.fund(self.wallet, dust_addr, 800, 5 * Q)
        frz_bch = self.chain.fund(self.wallet, dust_addr, 546)
        self.wallet.set_frozen_coin_state(['%s:%d' % frz_bch], True)
        self.assertEqual(self.outpoints(token_wallet.token_coins(self.wallet, CATEGORY)),
                         {mine, second, tok_nft, tok_cat, tok_dust})

    def test_choose_token_coins_and_bch_coins(self):
        tiers = {Q: TOKEN_TIER_A, 5 * Q: TOKEN_TIER_B}
        for n, (amt, sats) in enumerate(((5 * Q, 800), (7 * Q + 3, 650), (2 * Q, 1500), (4 * Q, 649), (Q - 1, 800))):
            self.chain.fund(self.wallet, self.addresses[n], sats, amt)
        coins = token_wallet.token_coins(self.wallet, CATEGORY)
        for seed in range(20):
            chosen = token_wallet.choose_token_coins(coins, tiers, random.Random(seed))
            self.assertTrue(1 <= len(chosen) <= tt.MAX_OWN_TOKEN_INPUTS)
            self.assertTrue(all(650 <= c['value'] <= 1500 and c['token_data'].amount >= Q for c in chosen))
        narrow = {Q: token_tier(CATEGORY, Q, output_value=705, min_input_value=600, max_input_value=705)}
        chosen = token_wallet.choose_token_coins([c for c in coins if c['value'] == 649], narrow, random.Random(1))
        self.assertEqual([c['value'] for c in chosen], [649])

        def bucket(name, *vals):
            return (name, [dict(value=v, prevout_hash=name, prevout_n=i) for i, v in enumerate(vals)])

        def pick(bs, fused=()):
            return sorted((c['prevout_hash'], c['value'])
                          for c in token_wallet.choose_bch_coins(bs, lambda a: a in fused, random.Random(1)))
        bs = [bucket('a', 80000), bucket('b', 90000), bucket('c', 100000), bucket('d', 60000)]
        self.assertEqual(pick(bs, fused={'c', 'd'}), [('c', 100000), ('d', 60000)])
        self.assertEqual(pick([bucket('a', 149999)]), [])
        self.assertEqual(pick([bucket('a', 150000)]), [('a', 150000)])
        self.assertEqual(pick([bucket('a', *[100000] * 8)]), [])
        self.assertEqual(pick([bucket('huge', 9000000), bucket('large', 5000000), bucket('s', 30000)]), [('large', 5000000)])
        # Distinct-address bch_needed check: 5x16k=80k across 2 reused addresses needs bch_needed(2)=130k -> rejected
        self.assertEqual(pick([bucket('r1', 16000, 16000, 16000), bucket('r2', 16000, 16000)]), [])
        # avoid_txids prefers unlinked BCH over linked fused BCH, falling back when only linked exists
        bs_link = [bucket('tx_linked', 100000), bucket('tx_free1', 100000), bucket('tx_free2', 100000)]
        picked = token_wallet.choose_bch_coins(bs_link, lambda a: True, random.Random(1), avoid_txids={'tx_linked'})
        self.assertNotIn('tx_linked', [c['prevout_hash'] for c in picked])
        # Unlinked unfused BCH is preferred over same-tx fused BCH (never co-spend remainder with sibling plain BCH)
        picked_unlinked = token_wallet.choose_bch_coins(
            [bucket('tx_linked', 150000), bucket('tx_free', 150000)],
            lambda a: a == 'tx_linked', random.Random(1), avoid_txids={'tx_linked'})
        self.assertEqual([c['prevout_hash'] for c in picked_unlinked], ['tx_free'])
        self.assertEqual(len(token_wallet.choose_bch_coins([bucket('tx_linked', 160000)], lambda a: True,
                                                           random.Random(1), avoid_txids={'tx_linked'})), 1)
        # strict_avoid=True refuses same-tx BCH even when no other BCH exists
        self.assertEqual(token_wallet.choose_bch_coins([bucket('tx_linked', 160000)], lambda a: True,
                                                       random.Random(1), avoid_txids={'tx_linked'},
                                                       strict_avoid=True), [])

        # Address-bucketing keeps reused token address atomic (never splits) & skips > MAX_OWN_TOKEN_INPUTS bucket
        td5 = tt.fungible(CATEGORY, 5 * Q)
        reused = [dict(address='addrA', value=800, token_data=td5, prevout_hash='t1', prevout_n=0),
                  dict(address='addrA', value=800, token_data=td5, prevout_hash='t2', prevout_n=0),
                  dict(address='addrB', value=800, token_data=td5, prevout_hash='t3', prevout_n=0)]
        for seed in range(20):
            chosen = token_wallet.choose_token_coins(reused, {Q: TOKEN_TIER_A}, random.Random(seed))
            addrs = [c['address'] for c in chosen]
            self.assertIn(addrs.count('addrA'), (0, 2))
        too_many = [dict(address='addrHuge', value=800, token_data=td5, prevout_hash='h%d' % i, prevout_n=0)
                    for i in range(tt.MAX_OWN_TOKEN_INPUTS + 1)]
        self.assertEqual(token_wallet.choose_token_coins(too_many, {Q: TOKEN_TIER_A}, random.Random(1)), [])

        # cumulative co-located plain BCH across chosen addresses never exceeds max_coloc
        coloc_coins = [dict(address='cA', value=800, token_data=td5, prevout_hash='ca1', prevout_n=0),
                       dict(address='cB', value=800, token_data=td5, prevout_hash='cb1', prevout_n=0)]
        for seed in range(15):
            picked_c = token_wallet.choose_token_coins(coloc_coins, {Q: TOKEN_TIER_A}, random.Random(seed),
                                                       coloc_counts={'cA': 4, 'cB': 4}, max_coloc=7)
            self.assertEqual(len(picked_c), 1)

        # Sibling anti-clustering: never co-spend distinct-address outputs from a txid in no_cluster_txids
        siblings = [dict(address='a%d' % i, value=1000, token_data=td5, prevout_hash='fus1', prevout_n=i)
                    for i in range(3)]
        for seed in range(10):
            chosen = token_wallet.choose_token_coins(siblings, {Q: TOKEN_TIER_A}, random.Random(seed),
                                                     no_cluster_txids={'fus1'})
            self.assertEqual(len(chosen), 1)
        # Non-fusion shared txid (not in no_cluster_txids) can still be fused together up to MAX_OWN_TOKEN_INPUTS
        self.assertEqual(len(token_wallet.choose_token_coins(siblings, {Q: TOKEN_TIER_A}, random.Random(1),
                                                             no_cluster_txids=set())), tt.MAX_OWN_TOKEN_INPUTS)


class TestRemaindersAndFusedDepth(W.PluginCase):

    def test_is_remainder_ownership_nft_and_recursive_depth(self):
        wallet = self.added(self.wallet(tokens=((7 * Q + 13, 800),)), autofuse=False)
        tx1 = self.token_fusion_into(wallet)
        txid1 = tx1.txid()
        coins1 = {c['prevout_n']: c for c in W.fusion_coins(wallet) if c['prevout_hash'] == txid1}
        self.assertEqual({n: self.plugin.is_fuz_coin(wallet, c) for n, c in coins1.items()},
                         {1: True, 2: True, 3: False, 4: True})
        self.assertEqual({n: self.plugin.get_coin_fuz_count(wallet, c) for n, c in coins1.items()},
                         {1: 1, 2: 1, 3: 0, 4: 1})
        self.assertTrue(token_wallet.is_remainder(wallet, coins1[3]))
        # fused token address does NOT mark the address as a fused plain-BCH address (defeats dust-bypass)
        fused_tok_addr = coins1[1]['address']
        fused_bch_addr = coins1[4]['address']
        self.assertFalse(self.plugin.is_fuz_address(wallet, fused_tok_addr))
        self.assertTrue(self.plugin.is_fuz_address(wallet, fused_bch_addr))
        dust_on_tok = self.chain.fund(wallet, fused_tok_addr, 1000)
        self.assertFalse(self.plugin.is_fuz_address(wallet, fused_tok_addr))
        dust_coin = [c for c in wallet.get_utxos(exclude_tokens=True) if (c['prevout_hash'], c['prevout_n']) == dust_on_tok][0]
        self.assertFalse(self.plugin.is_fuz_coin(wallet, dust_coin))
        # Input-style dict (missing 'token_data', as passed during recursive is_fuz_coin) is still detected as remainder!
        self.assertTrue(token_wallet.is_remainder(wallet, dict(prevout_hash=txid1, prevout_n=3)))
        self.assertFalse(token_wallet.is_remainder(wallet, dict(prevout_hash=txid1, prevout_n=1)))
        self.assertFalse(token_wallet.is_remainder(wallet, dict(prevout_hash=txid1, prevout_n=4)))

        # Second token fusion spending the remainder from tx1: its fused outputs must have depth 1, NOT 2!
        self.chain.coins[txid1, 4] = (coins1[4]['value'], 0)
        tx2 = self.token_fusion_into(wallet, token_coin=coins1[3], plain_coin=coins1[4],
                                     change_offset=4, token_tier=token_tier(CATEGORY, 10))
        fused_from_rem = next(c for c in W.fusion_coins(wallet) if c['prevout_hash'] == tx2.txid() and c['prevout_n'] == 1)
        self.assertTrue(self.plugin.is_fuz_coin(wallet, fused_from_rem, require_depth=0))
        self.assertFalse(self.plugin.is_fuz_coin(wallet, fused_from_rem, require_depth=1))
        self.assertEqual(self.plugin.get_coin_fuz_count(wallet, fused_from_rem, require_depth=2), 1)

        # Third-party spoofed FUZ\1+quantum tx (no wallet inputs) is NOT a remainder or fused
        spoof_tx, _ = tt.tx_from_components(
            [token_input(1, amount=Q + 7), token_output(2, amount=Q), token_output(3, amount=7)],
            bytes(32), TOKEN_TIER_A)
        wallet.transactions['spoof'] = spoof_tx
        self.assertFalse(token_wallet.is_remainder(wallet, dict(prevout_hash='spoof', prevout_n=2,
                                                                token_data=tt.fungible(CATEGORY, 7))))
        self.assertFalse(self.plugin.is_fuz_coin(wallet, dict(prevout_hash='spoof', prevout_n=1,
                                                              token_data=tt.fungible(CATEGORY, Q))))

        # NFT output on a wallet FUZ\1+quantum tx is NOT a remainder
        nft_td = token.OutputData(id=CATEGORY, amount=0, bitfield=token.Structure.HasNFT)
        self.assertFalse(token_wallet.is_remainder(wallet, dict(prevout_hash=txid1, prevout_n=3, token_data=nft_td)))

        # Multi-round token fuse_depth=2 treats 1x fused outputs as unfused until they complete a 2nd round
        self.chain.confirm(txid1)
        self.chain.confirm(tx2.txid())
        self.assertEqual({(c['prevout_hash'], c['prevout_n'])
                          for c in self.token_fusing.unfused_token_coins(wallet, CATEGORY)},
                         {(tx2.txid(), 2)})
        token_wallet.set_fuse_depth(wallet, 2)
        self.assertEqual({(c['prevout_hash'], c['prevout_n'])
                          for c in self.token_fusing.unfused_token_coins(wallet, CATEGORY)},
                         {(txid1, 1), (txid1, 2), (tx2.txid(), 1), (tx2.txid(), 2)})
        self.assertEqual(len(self.token_fusing.token_overview(wallet)[HEX].unfused), 4)
        token_wallet.set_fuse_depth(wallet, 1)


class TestTheManager(W.PluginCase):

    def choose(self, wallet):
        fusion = self.fusion(wallet)
        self.addCleanup(fusion.clear_coins)
        fusion.num_components = 23
        self.token_fusing.chooser(wallet, None, CATEGORY)(fusion, {Q: TOKEN_TIER_A})
        return fusion

    def funding_status(self, wallet):
        coins = self.token_fusing.unfused_token_coins(wallet, CATEGORY)
        return self.token_fusing.bch_funding_status(wallet, coins)

    def send_spec(self, wallet, tokens, amount):
        spec = TokenSendSpec()
        spec.payto_addr = wallet.get_receiving_addresses()[19]
        spec.change_addr = wallet.get_change_addresses()[0]
        spec.feerate, spec.send_satoshis = 1000, 10000
        spec.token_utxos = spec.make_token_utxos_dict(tokens)
        spec.non_token_utxos = spec.make_token_utxos_dict(wallet.get_utxos(exclude_tokens=True))
        spec.send_fungible_amounts = {HEX: amount}
        return spec

    def test_manager_lifecycle_cooldowns_daemon_and_tier_cache(self):
        # Passwords, server-status reset, and missing-Tor no-cooldown guard.
        wallet = self.wallet()
        wallet.update_password(None, 'right', encrypt=False)
        self.plugin.add_wallet(wallet, 'right')
        with self.assertRaises(InvalidPassword):
            self.token_fusing.enable_autofusing(wallet, 'wrong')
        self.token_fusing.enable_autofusing(wallet, 'right')
        self.plugin.remove_wallet(wallet)
        self.plugin.add_wallet(wallet, None)
        self.assertTrue(self.token_fusing.wants_password(wallet))
        self.token_fusing.password_given(wallet, 'right')
        self.assertTrue(self.token_fusing.is_autofusing(wallet))
        wallet.update_password('right', 'new', encrypt=False)
        self.token_fusing.new_password(wallet, 'new')
        self.assertEqual(self.token_fusing.autofusing_wallets[wallet], 'new')
        self.token_fusing.new_password(wallet, 'bad')
        self.assertFalse(self.token_fusing.is_autofusing(wallet))
        self.plugin.remove_wallet(wallet)

        self.token_fusing.set_server('old.example', 8788, False)
        self.token_fusing.notify_server_status(False, ('Failed', 'old error'))
        self.token_fusing.set_server('new.example', 8788, False)
        self.assertEqual(self.token_fusing.server_status, (True, ('Ok', '')))

        w_notor = self.added(self.wallet())
        self.token_fusing.set_server('remote.example', 8789, True)
        self.one_pass()
        self.assertEqual(self.token_fusing.next_auto.get(w_notor, {}), {})
        self.plugin.remove_wallet(w_notor)

        # Single active category, Tor cooldown bounds, and retry when tokens or BCH change.
        port = self.start_server(players=100, token_tiers=(TOKEN_TIER_A, TOKEN_TIER_C))
        self.token_fusing.set_server('localhost', port, False)
        w_act = self.wallet(bch_coins=(180000,))
        self.chain.fund(w_act, w_act.get_receiving_addresses()[7], 800, 4000, OTHER_CATEGORY)
        self.added(w_act, categories=(HEX, OTHER_HEX))

        clock = [time.monotonic()]
        self.token_fusing.clock = lambda: clock[0]
        self.plugin.enable_autofusing(w_act, None)
        with w_act.lock, mock.patch.object(self.plugin, 'start_fusion') as start_bch:
            self.one_pass()
            start_bch.assert_not_called()
        self.plugin.disable_autofusing(w_act)
        first, = self.live()
        self.wait_until(lambda: first.status[0] == 'waiting', 'not waiting')
        self.one_pass()
        self.assertEqual(self.live(), [first])
        self.token_fusing.set_categories(w_act, [])
        first.join(20)
        self.assertEqual(first.status, ('failed', 'Token no longer chosen'))

        token_wallet.set_categories(w_act, [HEX])
        clock[0] += token_wallet.AUTO_INTERVAL
        token_wallet.limiter.count = fusion_plugin.AUTOFUSE_RECENT_TOR_LIMIT_LOWER + 1
        self.one_pass()
        self.assertEqual(self.live(), [])
        token_wallet.limiter.count = 0
        self.one_pass()
        f, = self.live()
        self.wait_until(lambda: f.status[0] == 'waiting', 'not waiting')
        token_wallet.limiter.count = fusion_plugin.AUTOFUSE_RECENT_TOR_LIMIT_UPPER + 1
        self.one_pass()
        f.join(20)
        self.assertEqual(f.status, ('failed', 'Tor cooldown'))
        token_wallet.limiter.count = 0
        self.plugin.remove_wallet(w_act)

        self.token_fusing._tiers_cache = None
        w_ret = self.added(self.wallet(tokens=((Q - 1, 800),)))
        started = self.started_fusions()
        small, = self.pass_after(clock, 0, started)
        small.join(20)
        self.assertIn('no token coin fits', small.status[1])
        self.assertEqual(self.pass_after(clock, token_wallet.AUTO_INTERVAL, started), [])

        self.chain.fund(w_ret, w_ret.get_receiving_addresses()[9], 800, 6 * Q)
        orig_plan = token_client.TokenFusion.plan_outputs
        token_client.TokenFusion.plan_outputs = lambda *a, **kw: {}
        try:
            no_plan, = self.pass_after(clock, 0, started)
            no_plan.join(20)
            self.assertIn('No outputs available', no_plan.status[1])
            self.assertEqual(self.pass_after(clock, token_wallet.AUTO_INTERVAL, started), [])
            self.chain.fund(w_ret, w_ret.get_receiving_addresses()[12], 150000)
            retry, = self.pass_after(clock, 0, started)
            retry.join(20)
        finally:
            token_client.TokenFusion.plan_outputs = orig_plan
        self.plugin.remove_wallet(w_ret)

        # Daemon commands for starting, querying, and stopping the CashTokenFusion server.
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, 'token_tiers.json')
        self.addCleanup(os.rmdir, folder)
        self.addCleanup(os.remove, path)
        with open(path, 'w') as f_json:
            json.dump([{"category": HEX, "quantum": Q}], f_json)

        def cmd(name, *args):
            return getattr(self.plugin, name)(self.daemon(), {'subargs': args})

        self.assertEqual(cmd('fusion_token_server_status'), 'CashTokenFusion server not running')
        self.assertTrue(cmd('fusion_token_server_start', '127.0.0.1').startswith('error: expecting'))
        host, srv_port = cmd('fusion_token_server_start', '127.0.0.1,fusion.example', '0', path)
        srv = self.token_fusing.server
        self.addCleanup(srv.join, 5)
        self.assertEqual((host, srv_port, srv.announcehost), ('127.0.0.1', srv.port, 'fusion.example'))
        self.assertTrue(srv.exempt_testnet)
        self.assertEqual(cmd('fusion_token_server_status'), {'poolsizes': {}})
        self.assertEqual(cmd('fusion_token_server_stop'), 'ok')
        srv.join(10)

        donate = 'bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy'
        cmd('fusion_token_server_start', '127.0.0.1', '0', path, 'enforceiplimits', donate)
        srv2 = self.token_fusing.server
        self.addCleanup(srv2.join, 5)
        self.assertFalse(srv2.exempt_testnet)
        self.assertEqual(srv2.donation_address, Address.from_string(donate))
        cmd('fusion_token_server_stop')
        srv2.join(10)
        self.assertTrue(cmd('fusion_token_server_start', '127.0.0.1', '0', path, 'cert=/tmp/a.pem').startswith('error:'))

        # fetch_server_tiers, TTL cache, server-change invalidation, and remote-without-Tor fail-closed.
        port_t = self.start_server(players=100, token_tiers=(TOKEN_TIER_A, TOKEN_TIER_B, TOKEN_TIER_C))
        fetched = token_client.fetch_server_tiers('localhost', port_t, ssl=False)
        self.assertEqual(set(fetched), {HEX, OTHER_HEX})
        self.assertEqual([t.quantum for t in fetched[HEX]], [Q, 5 * Q])
        self.assertEqual([t.quantum for t in fetched[OTHER_HEX]], [100])

        self.token_fusing.set_server('localhost', port_t, False)
        self.assertEqual(self.token_fusing.server_tiers_info()[0], 'stale')
        done = []
        self.assertTrue(self.token_fusing.fetch_server_tiers(on_done=lambda: done.append(True)))
        self.wait_until(lambda: bool(done), 'server tiers fetch did not complete')
        state, tiers_info, err = self.token_fusing.server_tiers_info()
        self.assertEqual((state, set(tiers_info), err), ('ok', {HEX, OTHER_HEX}, ''))
        self.assertFalse(self.token_fusing.fetch_server_tiers(force=False))

        self.patch(self.plugin, 'get_torport', lambda: None)
        self.patch(self.plugin, 'scan_torport', lambda: None)
        self.token_fusing.set_server('tokens.example', 8789, True)
        self.assertEqual(self.token_fusing.server_tiers_info()[0], 'stale')
        done.clear()
        self.assertTrue(self.token_fusing.fetch_server_tiers(on_done=lambda: done.append(True)))
        self.wait_until(lambda: bool(done), 'remote no-tor error did not complete')
        state, tiers_info, err = self.token_fusing.server_tiers_info()
        self.assertEqual((state, tiers_info), ('error', {}))
        self.assertIn('Tor proxy required', err)

    def test_coin_selection_depth_colocation_and_token_send_ordering(self):
        # BCH selection holds wallet lock, preserves compact tx history, and scans identity incrementally.
        w_lock = self.added(self.wallet(tokens=(), bch_coins=(180000,)), autofuse=False)
        txid, = w_lock.transactions
        stored = w_lock.transactions[txid] = Transaction(w_lock.transactions[txid].raw)
        lock = w_lock.lock = W.WatchedLock(w_lock.lock)
        seen = []
        orig_select = fusion_plugin.select_coins
        self.patch(fusion_plugin, 'select_coins', lambda w: seen.append(lock.held()) or orig_select(w))
        self.token_fusing.bch_buckets(w_lock)
        self.assertEqual((seen, lock.held(), stored.is_memory_compact()), ([True], False, True))
        new, _ = self.chain.fund(w_lock, w_lock.get_receiving_addresses()[2], 90000)
        with mock.patch.object(tt, 'find_identity_outputs', wraps=tt.find_identity_outputs) as scan:
            token_wallet.identity_outpoints(w_lock)
            self.assertEqual([set(call.args[0]) for call in scan.call_args_list], [{new}])

        # Co-located BCH is swept atomically; dusted address does not block clean addresses.
        w_co = self.added(self.wallet(tokens=(), bch_coins=()), autofuse=False)
        addr_co = w_co.get_receiving_addresses()[0]
        tok_co = self.chain.fund(w_co, addr_co, 800, 5 * Q)
        plain_co = self.chain.fund(w_co, addr_co, 200000)
        self.assertEqual(self.funding_status(w_co), (True, 0, ''))
        self.assertEqual(set(self.choose(w_co).coins), {tok_co, plain_co})

        w_blk = self.added(self.wallet(tokens=(), bch_coins=(160000,)), autofuse=False)
        blocked, clean = w_blk.get_receiving_addresses()[5:7]
        tok_blk = self.chain.fund(w_blk, blocked, 800, 5 * Q)
        for _ in range(token_wallet.MAX_BCH_COINS + 1):
            self.chain.fund(w_blk, blocked, 546)
        self.assertEqual(self.funding_status(w_blk), (False, 0, 'dusted'))
        with self.assertRaises(token_wallet.FusionError):
            self.choose(w_blk)
        self.assertTrue(self.token_fusing.fits_nothing(w_blk, HEX, {tok_blk}))
        good = self.chain.fund(w_blk, clean, 800, 5 * Q)
        self.assertEqual(self.funding_status(w_blk), (True, 0, ''))
        self.assertIn(good, self.choose(w_blk).coins)

        # Reused token address stays atomic across depths; companion BCH must meet round depth & be independent.
        w_reuse = self.added(self.wallet(tokens=((3 * Q, 800),), bch_coins=(180000, 180000)), autofuse=False)
        self.chain.confirm(self.token_fusion_into(w_reuse).txid())
        old, = w_reuse.get_utxos(tokens_only=True)
        self.assertEqual(self.plugin.get_coin_fuz_count(w_reuse, old), 1)
        self.chain.fund(w_reuse, old['address'], 800, 4 * Q)
        independent = self.chain.fund(w_reuse, w_reuse.get_receiving_addresses()[16], 800, 5 * Q)
        token_wallet.set_fuse_depth(w_reuse, 2)
        self.assertEqual(set(self.choose(w_reuse).token_amounts), {independent})

        w_comp, _, _ = self.two_fusions_wallet()
        self.added(w_comp, autofuse=False)
        token_wallet.set_fuse_depth(w_comp, 2)
        for coin in w_comp.get_utxos(exclude_tokens=True):
            self.chain.fund(w_comp, coin['address'], 75000)
        self.assertEqual(self.funding_status(w_comp), (False, 1, 'need_bch'))

        w_ind = self.added(self.wallet(tokens=((5 * Q, 800),), bch_coins=(160000,)), autofuse=False)
        self.assertEqual(self.plugin.get_coin_fuz_count(w_ind, W.fusion_coins(w_ind)[0]), 0)
        tx1 = self.token_fusion_into(w_ind)
        self.chain.confirm(tx1.txid())
        fused_bch = w_ind.get_utxos(exclude_tokens=True)
        w_ind.set_frozen_coin_state(fused_bch, True)
        self.chain.fund(w_ind, w_ind.get_receiving_addresses()[15], 200000)
        token_wallet.set_fuse_depth(w_ind, 3)
        self.assertEqual(self.funding_status(w_ind), (False, 1, 'need_bch'))
        w_ind.set_frozen_coin_state(fused_bch, False)
        self.assertEqual(self.funding_status(w_ind), (False, 1, 'need_unlinked_bch'))

        tok = self.chain.fund(w_ind, w_ind.get_receiving_addresses()[16], 800, 5 * Q)
        plain = self.chain.fund(w_ind, w_ind.get_receiving_addresses()[17], 200000)
        coins = {W.outpoint(c): c for c in W.fusion_coins(w_ind)}
        tx2 = self.token_fusion_into(w_ind, token_coin=coins[tok], plain_coin=coins[plain], change_offset=4)
        self.chain.confirm(tx2.txid())
        self.assertEqual(self.funding_status(w_ind), (True, 1, ''))
        fusion = self.choose(w_ind)
        token_txids = {op[0] for op in fusion.token_amounts}
        plain_txids = {op[0] for op in fusion.coins if op not in fusion.token_amounts}
        self.assertTrue(plain_txids and token_txids.isdisjoint(plain_txids))

        # Token send avoids linking fused siblings while keeping normal order for non-fusion wallets.
        w_send, first, second = self.two_fusions_wallet()
        self.config.set_key(self.plugin.enabled_use_prefix + self.plugin.name, True)
        self.added(w_send, autofuse=False)
        extra = self.chain.fund(w_send, w_send.get_receiving_addresses()[18], 50000)
        tokens = sorted(w_send.get_utxos(tokens_only=True), key=lambda c: c['prevout_hash'] != first.txid())
        spec = self.send_spec(w_send, tokens, tokens[0]['token_data'].amount + 1)
        tx = w_send.make_token_send_tx(self.config, spec)
        self.assertCountEqual([i['prevout_hash'] for i in tx.inputs()], [first.txid(), second.txid(), extra[0]])
        spec.send_satoshis = 60000
        tx = w_send.make_token_send_tx(self.config, spec)
        self.assertEqual(len(tx.inputs()), 3)
        self.assertNotIn(extra[0], [i['prevout_hash'] for i in tx.inputs()])

        w_ord = self.added(self.wallet(tokens=(), bch_coins=()), autofuse=False)
        addrs = w_ord.get_receiving_addresses()
        self.chain._deliver_funding(w_ord, bytes.fromhex('ca' * 32), [
            (addrs[0], 800, tt.fungible(CATEGORY, 5 * Q), None), (addrs[1], 100000, None, None)], 100)
        for addr in addrs[2:12]:
            self.chain.fund(w_ord, addr, 1000)
        spec_ord = self.send_spec(w_ord, w_ord.get_utxos(tokens_only=True), 5 * Q)
        for enabled in (False, True):
            self.config.set_key(self.plugin.enabled_use_prefix + self.plugin.name, enabled)
            for spec_ord.send_satoshis in (5000, 20000):
                tx_ord = w_ord.make_token_send_tx(self.config, spec_ord)
                self.assertEqual(len(tx_ord.inputs()), 2, f'fee was {tx_ord.get_fee()} sats')

        # bch_needed fits token planning and returns reusable plain BCH change.
        tiers = token_server.TOKEN_BCH_TIERS
        for tok_in in (((Q, 800),), ((30 * Q + 1, 800), (11 * Q + 7, 1500))):
            for n in (1, 2, 7):
                need = token_wallet.bch_needed(n)
                bch = (need - (n - 1) * (need // n),) + (need // n,) * (n - 1)
                f = self.greeted(self.wallet(tokens=tok_in, bch_coins=bch), tiers=tiers)
                self.assertTrue(f.plan_outputs(TOKEN_TIER_A, random.Random(1), randbelow=random.Random(1).randrange))
        f2 = self.greeted(self.wallet(tokens=((5 * Q + 3, 800),), bch_coins=(80000, 70000)), tiers=tiers)
        plans = f2.plan_outputs(TOKEN_TIER_A, random.Random(1), randbelow=random.Random(1).randrange)
        buckets = [(i, [dict(value=s)]) for i, s in enumerate(plans[tiers[0]].plain)]
        self.assertTrue(token_wallet.choose_bch_coins(buckets, lambda a: True, random.Random(1)))


class TestSevenWalletsAndTwoCheats(W.PluginCase):
    HOLDINGS = (((5 * Q + 3, 651),), ((8 * Q, 675),), ((2 * Q + 77, 700), (9 * Q + 5, 1000)), ((12 * Q, 1000),),
                ((3 * Q, 1500), (10 * Q + 1, 800)), ((7 * Q + 1, 650),), ((4 * Q + 9, 800),))
    NO_PLAN = 'No outputs available for this CashTokenFusion round (the selected coins do not fit).'

    def wallets_wait(self, wallets):
        for _ in range(20):
            self.token_fusing.next_auto.clear()
            self.one_pass()
            started = self.plugin.get_all_fusions()
            self.wait_until(lambda: all(f.status[0] in ('waiting', 'failed') for f in started),
                            'wallets stalled', seconds=30)
            waiting = {f.target_wallet: f for f in started if f.status[0] == 'waiting'}
            if len(waiting) == len(wallets):
                return [waiting[w] for w in wallets]
        self.fail('no draw of outputs fitted in twenty tries')

    def test_seven_wallets_fuse_by_themselves_around_two_cheats(self):
        callbacks = self.queue_main_thread_calls()
        self.patch(server.Params, 'max_clients', 9)
        self.patch(token_server, 'TOKEN_BCH_TIERS', (10000,))
        looked = []
        orig_check = tt.check_before_signing
        self.patch(tt, 'check_before_signing',
                   lambda c, m, t, n, **kw: looked.append((len(c), len(m), t, n)) or orig_check(c, m, t, n, **kw))
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, 'token_tiers.json')
        self.addCleanup(os.rmdir, folder)
        self.addCleanup(os.remove, path)
        with open(path, 'w') as f:
            json.dump([{"category": HEX, "quantum": Q, "max_units": 100, "min_token_inputs": 6,
                        "min_fused_outputs": 12}], f)
        _host, port = self.plugin.fusion_token_server_start(self.daemon(), {'subargs': ('127.0.0.1', '0', path)})
        self.addCleanup(self.token_fusing.server.join, 5)
        self.token_fusing.set_server('localhost', port, False)

        wallets = [self.added(self.wallet(tokens=h, bch_coins=(160000 + 1000 * n, 140000 + 3000 * n)))
                   for n, h in enumerate(self.HOLDINGS)]
        before = [(W.token_balance(w), sum(w.get_balance())) for w in wallets]
        fusions = self.wallets_wait(wallets)
        low_sats = TokenMember('low sats', port, self.chain, token_amount=4 * Q + 9, token_sats=649,
                               category=CATEGORY, quanta=[Q], tiers=[10000], fault='low sats')
        liar = TokenMember('liar', port, self.chain, token_amount=4 * Q + 9, token_sats=800,
                           category=CATEGORY, quanta=[Q], tiers=[10000], fault='false amount')
        for cheat in (low_sats, liar):
            self.addCleanup(cheat.stop)
            cheat.start()

        controller = W.Announced.started.get(timeout=60)
        controller.join(240)
        self.assertFalse(controller.is_alive())
        for cheat in (low_sats, liar):
            cheat.join(30)
        for f in fusions:
            f.join(90)
            self.assertEqual(f.status[0], 'complete', f.status)

        for callback in callbacks:
            callback()
        self.assertEqual(low_sats.rounds[0]['covert_errors'], ['Validation error: token input value out of range'])
        self.assertTrue(low_sats.server_error.startswith('bad proof (for '))
        self.assertTrue(liar.server_error.startswith('you provided a bad input: token amount mismatch'))
        self.assertEqual(len(controller.blames), 2)
        self.assertEqual(looked, [(7 * 23, 23, TOKEN_TIER_A, 7 * 23)] * 7)

        tx, = self.chain.broadcast
        txid = tx.txid()
        self.assertTrue(tx.is_complete())
        self.assertEqual(tt.parse_fusion_op_return(tx.outputs()[0][1].script), (fusions[0].last_hash, Q))
        self.assertTrue(all(inp['signatures'][0].endswith('61') for inp in tx.inputs()))
        self.assertEqual(sum(td.amount for td in tx.token_datas() if td is not None), sum(b[0] for b in before))
        spenders = {bytes.fromhex(inp['pubkeys'][0]) for inp in tx.inputs()}
        self.assertFalse(spenders & (set(low_sats.keys) | set(liar.keys)))

        for w, (tok_before, sats_before), f, holding in zip(wallets, before, fusions, self.HOLDINGS):
            self.assertEqual(W.token_balance(w), tok_before)
            fused, remainders = W.token_fusion_outputs(tx, TOKEN_TIER_A, w)
            self.assertEqual(sum(fused), sum(a - a % Q for a, _s in holding))
            self.assertEqual(remainders, sorted(a % Q for a, _s in holding if a % Q))
            self.assertTrue(0 < sats_before - sum(w.get_balance()) <= MAX_FEE)
            self.assertEqual(len(w.frozen_coins_tmp), 0)
            mine = [c for c in W.fusion_coins(w) if c['prevout_hash'] == txid]
            self.assertEqual(sorted(c['token_data'].amount for c in mine if not self.plugin.is_fuz_coin(w, c)), remainders)
            self.assertRegex(w.labels.get(txid, ''),
                             r'^CashTokenFusion \(%s\) \d+\u21e2\d+, .* BCH \(\u2212\d+ sats fee\)$'
                             % token_client.short_category(HEX).replace('.', r'\.'))

        # After confirmation, wallets with sub-quantum remainders refuse to link txid's plain BCH;
        # once independent BCH arrives, cached server tiers skip them locally without opening connections,
        # and on a cold tier cache they ask once and remember fits_nothing.
        started = self.started_fusions()
        self.chain.confirm(txid)
        self.token_fusing.next_auto.clear()
        self.one_pass()
        self.assertEqual(started, [])
        for w in wallets:
            self.chain.fund(w, w.get_receiving_addresses()[15], 160000)
        self.token_fusing.next_auto.clear()
        self.one_pass()
        self.assertEqual(started, [])
        # Cold cache: at least one remainder wallet probes the server, warms the shared tier cache,
        # learns no quantum fits, and records fits_nothing (remaining wallets may skip locally as soon
        # as the first localhost greet() warms _tiers_cache); subsequent passes start zero connections.
        self.token_fusing._tiers_cache = None
        self.token_fusing.next_auto.clear()
        self.one_pass()
        self.assertGreaterEqual(len(started), 1)
        self.assertLessEqual(len(started), 5)
        for f in started:
            f.join(30)
            self.assertEqual(f.status, ('failed', 'no token coin fits any CashTokenFusion quantum offered by the server'))
        del started[:]
        self.token_fusing.next_auto.clear()
        self.one_pass()
        self.assertEqual(started, [])


if __name__ == '__main__':
    unittest.main()
