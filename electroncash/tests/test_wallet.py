import shutil
import tempfile
import sys
import unittest
import os
import json

from io import StringIO
from ..storage import WalletStorage, FINAL_SEED_VERSION
from .. import token
from .. import wallet
from ..wallet import TokenSendSpec, create_new_wallet, restore_wallet_from_text
from ..simple_config import SimpleConfig
from ..address import Address
from ..transaction import Transaction


class FakeSynchronizer(object):

    def __init__(self):
        self.store = []

    def add(self, address):
        self.store.append(address)


class WalletTestCase(unittest.TestCase):

    def setUp(self):
        super(WalletTestCase, self).setUp()
        self.user_dir = tempfile.mkdtemp()
        self.config = SimpleConfig({'electron_cash_path': self.user_dir})

        self.wallet_path = os.path.join(self.user_dir, "somewallet")

        self._saved_stdout = sys.stdout
        self._stdout_buffer = StringIO()
        sys.stdout = self._stdout_buffer

    def tearDown(self):
        super(WalletTestCase, self).tearDown()
        shutil.rmtree(self.user_dir)
        # Restore the "real" stdout
        sys.stdout = self._saved_stdout


class TestWalletStorage(WalletTestCase):

    def test_read_dictionary_from_file(self):

        some_dict = {"a":"b", "c":"d"}
        contents = json.dumps(some_dict)
        with open(self.wallet_path, "w") as f:
            contents = f.write(contents)

        storage = WalletStorage(self.wallet_path, manual_upgrades=True)
        self.assertEqual("b", storage.get("a"))
        self.assertEqual("d", storage.get("c"))

    def test_write_dictionary_to_file(self):

        storage = WalletStorage(self.wallet_path)

        some_dict = {
            u"a": u"b",
            u"c": u"d",
            u"seed_version": FINAL_SEED_VERSION}

        for key, value in some_dict.items():
            storage.put(key, value)
        storage.write()

        contents = ""
        with open(self.wallet_path, "r") as f:
            contents = f.read()
        self.assertEqual(some_dict, json.loads(contents))

class TestCreateRestoreWallet(WalletTestCase):

    def test_create_new_wallet(self):
        passphrase = 'mypassphrase'
        password = 'mypassword'
        encrypt_file = True
        d = create_new_wallet(path=self.wallet_path,
                              passphrase=passphrase,
                              password=password,
                              encrypt_file=encrypt_file,
                              config=self.config)
        wallet = d['wallet']  # type: Standard_Wallet
        wallet.check_password(password)
        self.assertEqual(passphrase, wallet.keystore.get_passphrase(password))
        self.assertEqual(d['seed'], wallet.keystore.get_seed(password))
        self.assertEqual(encrypt_file, wallet.storage.is_encrypted())

    def test_restore_wallet_from_text_mnemonic(self):
        text = 'head frost nest keep flavor winner pretty mimic truly sense snack laugh'
        passphrase = 'mypassphrase'
        password = 'mypassword'
        encrypt_file = True
        d = restore_wallet_from_text(text,
                                     path=self.wallet_path,
                                     passphrase=passphrase,
                                     password=password,
                                     encrypt_file=encrypt_file,
                                     config=self.config)
        wallet = d['wallet']  # type: Standard_Wallet
        self.assertEqual(passphrase, wallet.keystore.get_passphrase(password))
        self.assertEqual(text, wallet.keystore.get_seed(password))
        self.assertEqual(encrypt_file, wallet.storage.is_encrypted())
        self.assertEqual(Address.from_string('qrrqa5sv8xrg7lrq3l4c3ememxfwwsa09gcgf0r5jf'), wallet.get_receiving_addresses()[0])

    def test_restore_wallet_from_text_xpub(self):
        text = 'xpub6CUzEfgtza7ZNtfDGYwHPnbPMPiQh93mAbP6v7C3ozUgkZq4tXSgYb9qqZ62oh8RCeexdSF7ZJmTzCm5bdWLB3zSMF8rNfuY8kccNAsdF4d'
        d = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)
        wallet = d['wallet']  # type: Standard_Wallet
        self.assertEqual(text, wallet.keystore.get_master_public_key())
        self.assertEqual(Address.from_string('qzrseeup3rhehuaf9e6nr3sgm6t5eegufu96l404mu'), wallet.get_receiving_addresses()[0])

    def test_restore_wallet_from_text_xprv(self):
        text = 'xprv9y4nb6Akxru8R68sYGrihutfqUgMNxmiF83ViTf65MobJrRRyHWc1M8mSZJSmZ1nQCJntxmF99sKGkkcQQGziECvdkwA4kqxsH5srNAzRin'
        d = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)
        wallet = d['wallet']  # type: Standard_Wallet
        self.assertEqual(text, wallet.keystore.get_master_private_key(password=None))
        self.assertEqual(Address.from_string('qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9'), wallet.get_receiving_addresses()[0])

    def test_restore_wallet_from_text_addresses(self):
        text = 'qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9'
        d = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)
        wallet = d['wallet']  # type: Abstract_Wallet
        self.assertEqual(Address.from_string('qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9'), wallet.get_receiving_addresses()[0])
        self.assertEqual(1, len(wallet.get_receiving_addresses()))

    def test_restore_wallet_from_text_privkeys(self):
        text = 'Kz7FS9Adyj6RgSVGx5YLjZPanUhuze4yvcziZ1qLA24a3GJJZvBr'
        d = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)
        wallet = d['wallet']  # type: Abstract_Wallet
        addr0 = wallet.get_receiving_addresses()[0]
        self.assertEqual(Address.from_string('qzrseeup3rhehuaf9e6nr3sgm6t5eegufu96l404mu'), addr0)
        self.assertEqual('Kz7FS9Adyj6RgSVGx5YLjZPanUhuze4yvcziZ1qLA24a3GJJZvBr',
                         wallet.export_private_key(addr0, password=None))
        self.assertEqual(1, len(wallet.get_receiving_addresses()))


class TestAddrBalanceCache(WalletTestCase):

    def test_coinbase_balance_matures_with_height(self):
        text = 'qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9'
        w = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)['wallet']
        addr = w.get_receiving_addresses()[0]
        txid = '11' * 32
        w._history[addr] = [(txid, 1000)]
        w.txo[txid] = {addr: [(0, 5000, True)]}

        w.storage.put('stored_height', 1050)
        self.assertEqual((0, 0, 5000), w.get_addr_balance(addr))

        w.storage.put('stored_height', 1100)
        self.assertEqual((5000, 0, 0), w.get_addr_balance(addr))

    def _save_spend(self, history):
        w = restore_wallet_from_text('qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9',
                                     path=self.wallet_path, config=self.config)['wallet']
        addr = w.get_receiving_addresses()[0]
        funding, spending = '33' * 32, '44' * 32
        w._history[addr] = [(h, 1000 + i) for i, h in enumerate(history(funding, spending))]
        w.txo[funding] = {addr: [(1, 800, False)]}
        w.txi[spending] = {addr: [(funding + ':1', 800)]}
        w.storage.put('synchronizer_retired_change_scripthashes', ['55' * 32])
        w.save_transactions(write=True)
        return addr, wallet.Wallet(WalletStorage(self.wallet_path))

    def test_spend_without_received_coin_clears_history_on_load(self):
        # History has the spend but not the transaction that paid the coin.
        addr, w = self._save_spend(lambda funding, spending: [spending])
        self.assertEqual({}, w.get_addr_utxo(addr))
        self.assertEqual({}, w.storage.get('addr_history'))
        self.assertEqual([], w.storage.get('synchronizer_retired_change_scripthashes'))

    def test_consistent_spend_keeps_history_on_load(self):
        addr, w = self._save_spend(lambda funding, spending: [funding, spending])
        self.assertEqual({}, w.get_addr_utxo(addr))
        self.assertEqual(2, len(w.get_address_history(addr)))
        self.assertEqual(['55' * 32], w.storage.get('synchronizer_retired_change_scripthashes'))

    def test_add_tx_to_history_invalidates_balance(self):
        text = 'qr2q6aadv6nxmqwjt8qmax76yqp09mlqzq5jsz5fe9'
        w = restore_wallet_from_text(text, path=self.wallet_path, config=self.config)['wallet']
        addr = w.get_receiving_addresses()[0]
        self.assertEqual((0, 0, 0), w.get_addr_balance(addr))

        txid = '22' * 32
        w.txo[txid] = {addr: [(0, 7000, False)]}
        w.add_tx_to_history(txid)
        self.assertEqual((0, 7000, 0), w.get_addr_balance(addr))


class TestTokenSendHookAndSighashCache(WalletTestCase):

    def _fund(self, w, txid, vout, addr, value, token_data=None):
        hist = w._history.setdefault(addr, [])
        if (txid, 100) not in hist:
            hist.append((txid, 100))
        w.txo.setdefault(txid, {}).setdefault(addr, []).append((vout, value, False))
        if token_data is not None:
            w.ct_txo.setdefault(txid, {}).setdefault(addr, {})[vout] = token_data
        return dict(
            prevout_hash=txid, prevout_n=vout, address=addr, value=value, height=100,
            coinbase=False, is_frozen_coin=False, slp_token=None, token_data=token_data,
        )

    def _make_spec(self, w, tok_utxos, bch_utxos, cat_hex, amount, send_satoshis=0):
        addrs = w.get_receiving_addresses()
        spec = TokenSendSpec()
        spec.payto_addr = addrs[6]
        spec.change_addr = addrs[7]
        spec.feerate = 1000
        spec.send_satoshis = send_satoshis
        spec.token_utxos = TokenSendSpec.make_token_utxos_dict(tok_utxos)
        spec.non_token_utxos = TokenSendSpec.make_token_utxos_dict(bch_utxos)
        spec.send_fungible_amounts = {cat_hex: amount}
        return spec

    def test_token_send_without_plugin_and_with_avoid_linking_hook(self):
        mnemonic = 'head frost nest keep flavor winner pretty mimic truly sense snack laugh'
        w = restore_wallet_from_text(mnemonic, path=self.wallet_path, config=self.config)['wallet']
        addrs = w.get_receiving_addresses()
        cat_bytes = bytes.fromhex('11' * 32)
        cat_hex = cat_bytes[::-1].hex()
        ft = lambda amt: token.OutputData(id=cat_bytes, amount=amt, bitfield=token.Structure.HasAmount)

        tx_a, tx_b, tx_c, tx_d = 'aa' * 32, 'bb' * 32, 'cc' * 32, 'dd' * 32
        tok_a1 = self._fund(w, tx_a, 1, addrs[0], 1000, ft(50))
        tok_a2 = self._fund(w, tx_a, 2, addrs[1], 1000, ft(50))
        tok_b1 = self._fund(w, tx_b, 1, addrs[2], 1000, ft(50))
        bch_a = self._fund(w, tx_a, 3, addrs[3], 50000)
        bch_c = self._fund(w, tx_c, 0, addrs[4], 10000)
        tiny_d = self._fund(w, tx_d, 0, addrs[5], 1000)

        # Baseline with no plugin hook: spends token UTXOs in dict order (tx_a:1, tx_a:2)
        spec = self._make_spec(w, [tok_a1, tok_a2, tok_b1], [bch_a, bch_c], cat_hex, 80, send_satoshis=5000)
        tx = w.make_token_send_tx(self.config, spec)
        tok_ins = [(i['prevout_hash'], i['prevout_n']) for i in tx.inputs() if i.get('token_data')]
        self.assertEqual(tok_ins, [(tx_a, 1), (tx_a, 2)])

        # With token_send_avoid_linking returning {tx_a}: round-robin picks tx_a:1 and tx_b:1,
        # and BCH funding skips tx_a:3 in favor of independent tx_c:0.
        orig_run_hook = wallet.run_hook
        wallet.run_hook = lambda name, *a, **kw: ({tx_a} if name == 'token_send_avoid_linking' else orig_run_hook(name, *a, **kw))
        try:
            spec2 = self._make_spec(w, [tok_a1, tok_a2, tok_b1], [bch_a, bch_c], cat_hex, 80, send_satoshis=5000)
            tx2 = w.make_token_send_tx(self.config, spec2)
            tok_ins2 = [(i['prevout_hash'], i['prevout_n']) for i in tx2.inputs() if i.get('token_data')]
            bch_ins2 = [(i['prevout_hash'], i['prevout_n']) for i in tx2.inputs() if not i.get('token_data')]
            self.assertEqual(tok_ins2, [(tx_a, 1), (tx_b, 1)])
            self.assertEqual(bch_ins2, [(tx_c, 0)])

            # Rollback & fallback: when independent BCH is insufficient (1000 sats < 5000 + fee),
            # the failed first pass drops partial inputs cleanly and retries with full BCH set.
            spec3 = self._make_spec(w, [tok_a1, tok_a2, tok_b1], [bch_a, tiny_d], cat_hex, 80, send_satoshis=5000)
            tx3 = w.make_token_send_tx(self.config, spec3)
            bch_ins3 = [(i['prevout_hash'], i['prevout_n']) for i in tx3.inputs() if not i.get('token_data')]
            self.assertEqual(bch_ins3, [(tx_a, 3)])
            self.assertEqual(len(tx3.inputs()), 3)

            # When only BCH comes from tx_a and tok_b1 independently covers the FT payment,
            # deprioritize tx_a tokens so the payment uses tok_b1 + bch_a with zero same-tx linkage.
            spec_d21 = self._make_spec(w, [tok_a1, tok_b1], [bch_a], cat_hex, 30, send_satoshis=5000)
            tx_d21 = w.make_token_send_tx(self.config, spec_d21)
            tok_ins_d21 = [(i['prevout_hash'], i['prevout_n']) for i in tx_d21.inputs() if i.get('token_data')]
            bch_ins_d21 = [(i['prevout_hash'], i['prevout_n']) for i in tx_d21.inputs() if not i.get('token_data')]
            self.assertEqual(tok_ins_d21, [(tx_b, 1)])
            self.assertEqual(bch_ins_d21, [(tx_a, 3)])

            # Sibling-avoidance reordering must never make an originally affordable payment fail.
            tx_e, tx_f = 'ee' * 32, 'ff' * 32
            a1 = self._fund(w, tx_e, 1, addrs[8], 1000, ft(10))
            a2 = self._fund(w, tx_e, 2, addrs[9], 1000, ft(10))
            b1 = self._fund(w, tx_f, 1, addrs[10], 700, ft(10))
            wallet.run_hook = lambda name, *a, **kw: ({tx_e} if name == 'token_send_avoid_linking' else orig_run_hook(name, *a, **kw))
            spec_d01 = self._make_spec(w, [a1, a2, b1], [], cat_hex, 20, send_satoshis=800)
            tx_d01 = w.make_token_send_tx(self.config, spec_d01)
            tok_ins_d01 = [(i['prevout_hash'], i['prevout_n']) for i in tx_d01.inputs() if i.get('token_data')]
            self.assertEqual(tok_ins_d01, [(tx_e, 1), (tx_e, 2)])

            # Multi-conflict 3-tx fixture (A/B carry 20k BCH each, C has 0 BCH; separate={A, B};
            # need 5000 FT + 30k sat -> iterative deprioritization finds C + BCH(A, B) with zero linkage).
            tx_g, tx_h, tx_i = '10' * 32, '20' * 32, '30' * 32
            tok_g = self._fund(w, tx_g, 1, addrs[11], 1000, ft(5000))
            tok_h = self._fund(w, tx_h, 1, addrs[12], 1000, ft(5000))
            tok_i = self._fund(w, tx_i, 1, addrs[13], 1000, ft(5000))
            bch_g = self._fund(w, tx_g, 2, addrs[14], 20000)
            bch_h = self._fund(w, tx_h, 2, addrs[15], 20000)
            wallet.run_hook = lambda name, *a, **kw: ({tx_g, tx_h} if name == 'token_send_avoid_linking' else orig_run_hook(name, *a, **kw))
            spec_n05 = self._make_spec(w, [tok_g, tok_h, tok_i], [bch_g, bch_h], cat_hex, 5000, send_satoshis=30000)
            tx_n05 = w.make_token_send_tx(self.config, spec_n05)
            tok_ins_n05 = [(i['prevout_hash'], i['prevout_n']) for i in tx_n05.inputs() if i.get('token_data')]
            bch_ins_n05 = {(i['prevout_hash'], i['prevout_n']) for i in tx_n05.inputs() if not i.get('token_data')}
            self.assertEqual(tok_ins_n05, [(tx_i, 1)])
            self.assertEqual(bch_ins_n05, {(tx_g, 2), (tx_h, 2)})

            # Single high-value conflict branching finds B+C funded by A (50k) instead of joint deprioritization.
            tx_r1, tx_r2, tx_r3 = '41' * 32, '42' * 32, '43' * 32
            tok_r1 = self._fund(w, tx_r1, 1, addrs[0], 1000, ft(1))
            tok_r2 = self._fund(w, tx_r2, 1, addrs[1], 1000, ft(1))
            tok_r3 = self._fund(w, tx_r3, 1, addrs[2], 1000, ft(1))
            bch_r1 = self._fund(w, tx_r1, 2, addrs[3], 50000)
            bch_r2 = self._fund(w, tx_r2, 2, addrs[4], 1000)
            wallet.run_hook = lambda name, *a, **kw: ({tx_r1, tx_r2, tx_r3} if name == 'token_send_avoid_linking' else orig_run_hook(name, *a, **kw))
            spec_r21 = self._make_spec(w, [tok_r1, tok_r2, tok_r3], [bch_r1, bch_r2], cat_hex, 2, send_satoshis=10000)
            tx_r21 = w.make_token_send_tx(self.config, spec_r21)
            tok_ins_r21 = {(i['prevout_hash'], i['prevout_n']) for i in tx_r21.inputs() if i.get('token_data')}
            bch_ins_r21 = {(i['prevout_hash'], i['prevout_n']) for i in tx_r21.inputs() if not i.get('token_data')}
            self.assertEqual(tok_ins_r21, {(tx_r2, 1), (tx_r3, 1)})
            self.assertEqual(bch_ins_r21, {(tx_r1, 2)})

            # Batching must never turn an affordable 2-input standard send into a >100kB nonstandard tx.
            tx_big = '55' * 32
            big_a1 = self._fund(w, tx_big, 1, addrs[0], 1000, ft(1))
            big_a2 = self._fund(w, tx_big, 2, addrs[1], 1000, ft(1000))
            others = [self._fund(w, f'{idx + 0x100:064x}', 1, addrs[idx % len(addrs)], 1000, ft(1))
                      for idx in range(724)]
            sep_big = {tx_big} | {u['prevout_hash'] for u in others}
            wallet.run_hook = lambda name, *a, **kw: (sep_big if name == 'token_send_avoid_linking' else orig_run_hook(name, *a, **kw))
            spec_r09 = self._make_spec(w, [big_a1, big_a2, *others], [], cat_hex, 725, send_satoshis=0)
            tx_r09 = w.make_token_send_tx(self.config, spec_r09)
            self.assertLessEqual(tx_r09.estimated_size(), 100_000)
            self.assertLessEqual(len(tx_r09.inputs()), 2)

            # spec.opreturn_msg aligns token_datas with outputs even when dust change is stripped.
            wallet.run_hook = orig_run_hook
            spec_op = self._make_spec(w, [tok_r1], [], cat_hex, 1, send_satoshis=0)
            spec_op.opreturn_msg = b'hello'
            tx_op = w.make_token_send_tx(self.config, spec_op)
            self.assertEqual(len(tx_op.outputs()), len(tx_op.token_datas()))

            # Retrying a failed TokenSendSpec without change_addr raises NotEnoughFunds, not AssertionError.
            spec_retry = wallet.TokenSendSpec()
            spec_retry.payto_addr = addrs[1]
            spec_retry.feerate = 1000
            spec_retry.send_satoshis = 999999999
            spec_retry.token_utxos = {tx_r1 + ':1': tok_r1}
            spec_retry.non_token_utxos = {}
            spec_retry.send_fungible_amounts = {cat_hex: 1}
            for _attempt in range(2):
                with self.assertRaises(wallet.NotEnoughFunds):
                    w.make_token_send_tx(self.config, spec_retry)
        finally:
            wallet.run_hook = orig_run_hook

    def test_invalidate_common_sighash_cache_clears_utxos_cache(self):
        tx = Transaction(None)
        tx._cached_sighash_tup = ((1, 1), (b'a' * 32, b'b' * 32, b'c' * 32))
        tx._cached_sighash_utxos = (1, b'd' * 32)
        tx.invalidate_common_sighash_cache()
        self.assertFalse(hasattr(tx, '_cached_sighash_tup'))
        self.assertFalse(hasattr(tx, '_cached_sighash_utxos'))
