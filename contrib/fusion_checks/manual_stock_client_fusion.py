#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -*- mode: python3 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Seven alpha13 wallets complete a round after one is expelled during blame."""
import unittest

from electroncash_plugins.fusion import covert
from electroncash_plugins.fusion import fusion as client
from electroncash_plugins.fusion import server
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion.protocol import Protocol
from . import wallets as W
from .scripted import Case


NO_OUTPUTS = 'No outputs available at any tier (selected inputs were too small / too large).'


class TestTheAlpha13ClientStillFuses(Case):
    def setUp(self):
        self.without_native_library()
        for target, name, value in W.WALLET_TIMELINE:
            self.patch(target, name, value)
        self.patch(server.ClientThread.recv, '__kwdefaults__', dict(timeout=W.COMMITMENT_PATIENCE))
        self.patch(server.Params, 'tiers', [10000])
        self.patch(server.Params, 'max_clients', 7)
        # (their covert connections are not to count against whatever runs later in this process)
        self.patch(covert, 'limiter', covert.TorLimiter(covert.TOR_COOLDOWN_TIME))
        self.chain = W.WalletChain()
        self.srv = server.FusionServer(None, self.chain, '127.0.0.1', 0)
        self.srv.noisy = False
        self.srv.start()
        self.addCleanup(self.srv.join, 5)
        self.addCleanup(self.srv.stop)
        self.wallets = []
        for n in range(7):
            wallet = self.chain.new_wallet(self)
            for address, sats in zip(wallet.get_receiving_addresses(), (110000 + 1000 * n, 90000 + 3000 * n, 60000)):
                self.chain.fund(wallet, address, sats)
            self.wallets.append(wallet)
        self.before = [sum(wallet.get_balance()) for wallet in self.wallets]

    def start(self, wallet):
        # Retry random output draws that miss the minimum component count, as autofusion does.
        for _attempt in range(20):
            recorder = W.Recorder()
            fusion = client.Fusion(recorder, wallet, 'localhost', self.srv.port, False, None, None)
            fusion.recorder = recorder          # a fusion holds its plugin weakly; keep the stand-in alive with it
            fusion.add_coins_from_wallet(wallet, None, wallet.get_utxos())
            fusion.start(inactive_timeout=600)
            self.wait_until(lambda: fusion.status[0] not in ('setup', 'connecting'),
                            'the client did not get as far as its outputs', seconds=30)
            if fusion.status[0] != 'failed':
                return fusion
            self.assertEqual(fusion.status[1], NO_OUTPUTS)
            fusion.join(10)
        self.fail('no draw of outputs fitted in twenty tries')

    def check_fused(self, tx, wallets, before, fusions):
        txid = tx.txid()
        self.assertTrue(tx.is_complete())
        # alpha13's transaction: its OP_RETURN with the session hash and nothing after it, and no token anywhere
        session_hash, quantum = tt.parse_fusion_op_return(tx.outputs()[0][1].script)
        self.assertEqual((session_hash, quantum), (fusions[0].last_hash, None))
        self.assertTrue(all(token_data is None for token_data in tx.token_datas()))
        for wallet, sats_before, fusion in zip(wallets, before, fusions):
            self.assertEqual(fusion.status, ('complete', 'txid: ' + txid))
            self.assertEqual((fusion.tier, fusion.last_hash), (10000, fusions[0].last_hash))
            fee = sats_before - sum(wallet.get_balance())
            self.assertTrue(0 < fee <= client.MAX_FEE, fee)
            mine = [value for _type, address, value in tx.outputs()[1:] if wallet.is_mine(address)]
            self.assertGreaterEqual(len(mine) + 3, client.MIN_TX_COMPONENTS)
            self.assertEqual(sum(mine), sum(wallet.get_balance()))         # all it has now came out of this fusion
            self.assertEqual(len(wallet.frozen_coins_tmp), 0)
            self.assertIn(txid, wallet.transactions)
            self.assertTrue(wallet.labels[txid].startswith("CashFusion "))
        fee = sum(inp['value'] for inp in tx.inputs()) - sum(value for _t, _a, value in tx.outputs())
        self.assertGreaterEqual(fee, len(tx.serialize()) // 2)

    def test_the_wallets_blame_a_coin_that_is_not_what_its_owner_says(self):
        callbacks = self.queue_main_thread_calls()
        fusions = [self.start(wallet) for wallet in self.wallets]
        self.wait_until(lambda: all(fusion.status[0] == 'running' for fusion in fusions),
                        'the wallets are not all in the fusion', seconds=60)
        outpoint, (_pubkey, sats) = next(iter(fusions[0].coins.items()))
        self.chain.misstate(outpoint, sats + 1)
        for fusion in fusions:
            fusion.join(240)
            self.assertFalse(fusion.is_alive())
        for callback in callbacks:
            callback()
        self.assertEqual(fusions[0].status[0], 'failed')
        self.assertIn('you provided a bad input: amount mismatch', fusions[0].status[1])
        self.assertEqual((len(self.chain.broadcast), len(self.chain.rejected)), (1, 1))
        self.assertEqual([fusion.roundcount for fusion in fusions[1:]], [2] * 6)
        tx = self.chain.broadcast[0]
        self.check_fused(tx, self.wallets[1:], self.before[1:], fusions[1:])
        self.assertEqual(len(tx.inputs()), 18)
        self.assertEqual((server.Params.num_components, Protocol.VERSION), (23, b'alpha13'))
        # the one who was expelled has its coins back, untouched
        self.assertEqual((sum(self.wallets[0].get_balance()), len(self.wallets[0].frozen_coins_tmp)), (self.before[0], 0))


if __name__ == '__main__':
    unittest.main()
