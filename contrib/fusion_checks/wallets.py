#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""In-memory wallets, fake chain, and shared test base classes (ClientCase, RealServerCase, PluginCase)."""

import queue
import shutil
import tempfile
import threading
from collections import defaultdict

from electroncash import Transaction, token
from electroncash.simple_config import SimpleConfig
from electroncash.wallet import create_new_wallet

from electroncash_plugins.fusion import covert
from electroncash_plugins.fusion import plugin as fusion_plugin
from electroncash_plugins.fusion import server
from electroncash_plugins.fusion import token_client
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion import token_server
from electroncash_plugins.fusion import token_wallet
from electroncash_plugins.fusion.protocol import Protocol
from electroncash_plugins.fusion.util import sha256
from .scripted import CATEGORY, OTHER_CATEGORY, Q, TOKEN_TIER_A, Case, Chain

WALLET_TIMELINE = ((server, 'COVERT_CLIENT_TIMEOUT', 100),
                   (Protocol, 'WARMUP_TIME', 5.0),
                   (Protocol, 'STANDARD_TIMEOUT', 10.0),
                   (Protocol, 'COVERT_CONNECT_WINDOW', 2.0),
                   (Protocol, 'COVERT_SUBMIT_WINDOW', 2.0),
                   (Protocol, 'COVERT_SUBMIT_TIMEOUT', 15.0),
                   (Protocol, 'TS_EXPECTING_COMMITMENTS', 12.0),
                   (Protocol, 'T_START_COMPS', 14.0),
                   (Protocol, 'TS_EXPECTING_COVERT_COMPONENTS', 36.0),
                   (Protocol, 'T_START_SIGS', 40.0),
                   (Protocol, 'TS_EXPECTING_COVERT_SIGNATURES', 48.0),
                   (Protocol, 'T_EXPECTING_CONCLUSION', 58.0),
                   (Protocol, 'T_START_CLOSE', 60.0),
                   (Protocol, 'T_START_CLOSE_BLAME', 100.0))
COMMITMENT_PATIENCE = 14.0
TIERS = (10000, 12000, 15000, 18000, 22000, 27000, 33000, 39000)
HEX = token_wallet.category_hex(CATEGORY)
OTHER_HEX = token_wallet.category_hex(OTHER_CATEGORY)


class WatchedLock:
    """RLock wrapper that tracks whether the current thread holds the lock."""

    def __init__(self, lock):
        self.lock, self.holders = lock, []

    def acquire(self, *args, **kwargs):
        got = self.lock.acquire(*args, **kwargs)
        if got:
            self.holders.append(threading.get_ident())
        return got

    def release(self):
        self.holders.remove(threading.get_ident())
        self.lock.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()

    def held(self):
        return threading.get_ident() in self.holders


class Recorder:
    def __init__(self):
        self.server_status = []
        self.donation_address = []

    def notify_server_status(self, good, tup=None):
        self.server_status.append((good, tup))

    def set_remote_donation_address(self, address):
        self.donation_address.append(address)

    def update_coins_ui(self, wallet):
        pass


class PluginManager:
    daemon_commands = {}

    def close_plugin(self, plugin):
        pass


class Announced(token_server.TokenFusionController):
    started = None

    def run(self):
        self.blames = []
        self.started.put(self)
        super().run()

    def validate_blame(self, blame, *args):
        self.blames.append(blame.blame_reason)
        return super().validate_blame(blame, *args)

    def new_covert_server(self):
        self.covert_server = super().new_covert_server()
        return self.covert_server


class WalletChain(Chain):
    """In-memory Electrum network for Standard_Wallet and fusion plugin/server tests."""
    tor_controller = None

    def __init__(self):
        super().__init__()
        self.wallets = []
        self.history = defaultdict(list)
        self.funded = 0
        self.seen = {}

    def is_connected(self): return True
    def blockchain(self): return None
    def get_local_height(self): return 500
    def suggest_locktime(self): return 0
    def get_server_height(self): return 500
    def callback_listener_count(self, name): return 0
    def register_callback(self, *args): pass
    def unregister_callback(self, *args): pass
    def trigger_callback(self, *args): pass

    def new_wallet(self, testcase):
        user_dir = tempfile.mkdtemp()
        testcase.addCleanup(shutil.rmtree, user_dir, True)
        config = SimpleConfig({'electron_cash_path': user_dir})
        wallet = create_new_wallet(path=None, config=config)['wallet']
        wallet.network = self
        wallet.up_to_date = True
        wallet.test_config = config
        self.wallets.append(wallet)
        return wallet

    def _deliver_funding(self, wallet, prev_txid, out_specs, height):
        """Serialize a synthetic 1-input funding tx and deliver UTXO/history callbacks to `wallet`.

        `out_specs` is a list of (address, sats, token_data_or_None, nft_bytes_or_None).
        """
        raw = bytes([1, 0, 0, 0, 1]) + prev_txid + bytes(4) + bytes([0]) + bytes([255] * 4) + bytes([len(out_specs)])
        for address, sats, td, _nft in out_specs:
            script = token.wrap_spk(td, address.to_script()) if td is not None else address.to_script()
            raw += sats.to_bytes(8, 'little') + bytes([len(script)]) + script
        tx = Transaction((raw + bytes(4)).hex())
        txid = tx.txid()
        with self.lock:
            for n, (address, sats, td, nft) in enumerate(out_specs):
                item = {"height": height, "tx_hash": txid, "tx_pos": n, "value": sats}
                if td is not None:
                    item["token_data"] = {"amount": str(td.amount), "category": td.id[::-1].hex()}
                    if nft is not None:
                        item["token_data"]["nft"] = {"capability": "none", "commitment": nft.hex()}
                self.utxos[address.to_scripthash_hex()].append(item)
                self.coins[txid, n] = (sats, td.amount if td is not None else 0)
                self.history[address].append((txid, height))
            histories = {address: list(self.history[address]) for address, *_ in out_specs}
        wallet.receive_tx_callback(txid, tx, height)
        for address, history in histories.items():
            wallet.receive_history_callback(address, history, {})
        return txid

    def fund(self, wallet, address, sats, tokens=0, category=CATEGORY, height=100, nft=None):
        self.funded += 1
        td = None
        if tokens or nft is not None:
            bitfield = token.Structure.HasAmount if tokens else 0
            if nft is not None:
                bitfield |= token.Structure.HasNFT | (token.Structure.HasCommitmentLength if nft else 0)
            td = token.OutputData(id=bytes(category), amount=tokens, bitfield=bitfield, commitment=nft or b'')
        txid = self._deliver_funding(wallet, sha256(b'made-up funding %d' % self.funded),
                                     [(address, sats, td, nft)], height)
        return txid, 0

    def fund_genesis(self, wallet, identity_address, token_address, tokens, height=100):
        self.funded += 1
        category = sha256(b'made-up funding %d' % self.funded)
        td = token.OutputData(id=category, amount=tokens, bitfield=token.Structure.HasAmount)
        txid = self._deliver_funding(wallet, category,
                                     [(identity_address, 70000, None, None), (token_address, 1000, td, None)], height)
        return category, (txid, 0), (txid, 1)

    def broadcast_transaction2(self, tx, timeout=None):
        txid = tx.txid()
        with self.lock:
            if txid in self.seen:
                return True, txid
        result = super().broadcast_transaction2(tx, timeout)
        with self.lock:
            if txid in self.seen:
                return result
            self.seen[txid] = tx
            for n, ((_type, _addr, val), td) in enumerate(zip(tx.outputs(), tx.token_datas())):
                self.coins[(txid, n)] = (val, td.amount if td is not None else 0)
            touched = set(inp['address'] for inp in tx.inputs())
            touched.update(addr for _type, addr, _value in tx.outputs()[1:])
            histories = {}
            for address in touched:
                self.history[address].append((txid, 0))
                histories[address] = list(self.history[address])
        for wallet in list(self.wallets):
            mine = [address for address in histories if wallet.is_mine(address)]
            if mine:
                wallet.receive_tx_callback(txid, Transaction(tx.serialize()), 0)
                for address in mine:
                    wallet.receive_history_callback(address, histories[address], {})
        return result

    def misstate(self, outpoint, sats):
        with self.lock:
            _old, tokens = self.coins[outpoint]
            self.coins[outpoint] = (sats, tokens)
            for items in self.utxos.values():
                for item in items:
                    if (item['tx_hash'], item['tx_pos']) == outpoint:
                        item['value'] = sats

    def confirm(self, txid, height=101):
        with self.lock:
            histories = {}
            for address, items in self.history.items():
                if (txid, 0) in items:
                    items[items.index((txid, 0))] = (txid, height)
                    histories[address] = list(items)
        for wallet in list(self.wallets):
            for address, history in histories.items():
                if wallet.is_mine(address):
                    wallet.receive_history_callback(address, history, {})


def outpoint(coin):
    return coin['prevout_hash'], coin['prevout_n']


def fusion_coins(wallet):
    return wallet.get_utxos(tokens_only=True) + wallet.get_utxos()


def token_balance(wallet, category=CATEGORY):
    return sum(coin['token_data'].amount for coin in wallet.get_utxos(tokens_only=True)
               if coin['token_data'].id == bytes(category))


def token_fusion_outputs(tx, token_tier, wallet):
    fused, remainders = [], []
    for (_type, address, _value), token_data in zip(tx.outputs(), tx.token_datas()):
        if token_data is not None and wallet.is_mine(address):
            (fused if tt.is_fused_amount(token_data.amount,
                                         token_tier.quantum) else remainders).append(token_data.amount)
    return sorted(fused), sorted(remainders)


class ClientCase(Case):
    def setUp(self):
        self.without_native_library()
        self.chain = WalletChain()
        self.patch(covert, 'limiter', covert.TorLimiter(covert.TOR_COOLDOWN_TIME))

    def wallet(self, tokens=((5 * Q + 3, 800),), bch_coins=(110000, 90000), category=CATEGORY):
        wallet = self.chain.new_wallet(self)
        addresses = iter(wallet.get_receiving_addresses())
        for amount, sats in tokens:
            self.chain.fund(wallet, next(addresses), sats, amount, category)
        for sats in bch_coins:
            self.chain.fund(wallet, next(addresses), sats)
        return wallet

    def fusion(self, wallet, port=1, category=CATEGORY, chooser=None):
        recorder = Recorder()
        fusion = token_client.TokenFusion(recorder, wallet, 'localhost', port, False, None, None, category,
                                          chooser=chooser)
        fusion.recorder = recorder
        return fusion

    def greeted(self, wallet, token_tiers=(TOKEN_TIER_A,), **params):
        fusion = self.fusion(wallet)
        fusion.num_components = params.get('num_components', 23)
        fusion.component_feerate = params.get('component_feerate', 1000)
        fusion.min_excess_fee = params.get('min_excess_fee', 12)
        fusion.max_excess_fee = params.get('max_excess_fee', 300000)
        fusion.available_tiers = params.get('tiers', TIERS)
        fusion.token_tiers = {t.quantum: t for t in token_tiers}
        fusion.add_coins_from_wallet(wallet, None, fusion_coins(wallet))
        self.addCleanup(fusion.clear_coins)
        return fusion


class RealServerCase(ClientCase):
    def setUp(self):
        super().setUp()
        for target, name, value in WALLET_TIMELINE:
            self.patch(target, name, value)
        self.patch(token_server.TokenClientThread.recv, '__kwdefaults__', dict(timeout=COMMITMENT_PATIENCE))
        self.patch(token_server, 'TokenFusionController', Announced)
        self.patch(Announced, 'started', queue.Queue())

    def start_server(self, players, token_tiers=(TOKEN_TIER_A,)):
        self.patch(server.Params, 'max_clients', players)
        self.srv = token_server.TokenFusionServer(None, self.chain, '127.0.0.1', 0, token_tiers, tiers=(10000, 12000))
        self.srv.noisy = False
        self.srv.start()
        self.addCleanup(self.srv.join, 5)
        self.addCleanup(self.srv.stop)
        return self.srv.port

    def client(self, wallet, port, category=CATEGORY):
        fusion = self.fusion(wallet, port, category,
                             chooser=lambda f, ts_: f.add_coins_from_wallet(wallet, None, fusion_coins(wallet)))
        fusion.start(inactive_timeout=600)
        return fusion


class PluginCase(RealServerCase):
    def setUp(self):
        super().setUp()
        user_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, user_dir, True)
        self.config = SimpleConfig({'electron_cash_path': user_dir})
        self.patch(fusion_plugin.Network, 'get_instance', staticmethod(lambda: self.chain))
        self.patch(fusion_plugin.FusionPlugin, 'scan_torport', lambda plugin: None)
        self.patch(token_wallet, 'limiter', type('Limiter', (), {'count': 0})())
        self.plugin = self.new_plugin()
        self.addCleanup(self.plugin.close)
        self.token_fusing = self.plugin.token_fusing

    def new_plugin(self):
        return fusion_plugin.FusionPlugin(PluginManager(), self.config, 'fusion')

    def added(self, wallet, categories=(HEX,), autofuse=True):
        if categories is not None:
            token_wallet.set_categories(wallet, categories)
        self.plugin.add_wallet(wallet, None)
        if autofuse:
            self.token_fusing.enable_autofusing(wallet, None)
        return wallet

    def one_pass(self):
        self.plugin._run_iter = 49
        self.plugin.run()

    def live(self):
        return [f for f in self.plugin.get_all_fusions() if f.is_alive()]

    def token_fusion_into(self, wallet, token_coin=None, plain_coin=None, change_offset=0, token_tier=TOKEN_TIER_A):
        if token_coin is None:
            token_coin, = wallet.get_utxos(tokens_only=True)
        if plain_coin is None:
            plain_coin = wallet.get_utxos()[0]
        for coin in (token_coin, plain_coin):
            wallet.add_input_info(coin)
        change = wallet.get_change_addresses()[change_offset:change_offset + 4]
        amount = token_coin['token_data'].amount
        q = token_tier.quantum
        first = min(3 * q, amount - amount % q)
        second = amount - amount % q - first
        tokens = [first, second, amount % q]

        def component(coin=None, address=None, sats=0, token_amount=0):
            comp = token_wallet.token_pb.Component(salt_commitment=bytes(32))
            if coin is not None:
                comp.input.prev_txid, comp.input.prev_index = bytes.fromhex(coin['prevout_hash'])[::-1], coin['prevout_n']
                comp.input.pubkey = bytes.fromhex(wallet.get_public_keys(coin['address'])[0])
                comp.input.amount = coin['value']
                if coin['token_data'] is not None:
                    comp.input.token.category = token_tier.category
                    comp.input.token.amount = coin['token_data'].amount
            else:
                comp.output.scriptpubkey, comp.output.amount = address.to_script(), sats
                if token_amount:
                    comp.output.token.category, comp.output.token.amount = token_tier.category, token_amount
            return comp.SerializeToString()

        components = [component(token_coin), component(plain_coin)]
        # Include foreign participants' inputs and fused outputs so the synthetic transaction
        # satisfies all globally invariant CashTokenFusion structural floors (>=6 inputs, >=12 fused outputs).
        foreign_pub = bytes.fromhex('02' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
        foreign_addr = tt.Address.from_pubkey(foreign_pub)
        self.chain.funded += 1
        f_seq = self.chain.funded
        for fi, f_tok in enumerate((2 * q, 2 * q, 2 * q, 2 * q, 3 * q)):
            f_txid_b = (f_seq * 16 + fi).to_bytes(32, 'big')
            f_txid_hex = f_txid_b[::-1].hex()
            f_sats = token_tier.output_value
            f_in = token_wallet.token_pb.Component(salt_commitment=bytes(32))
            f_in.input.prev_txid = f_txid_b
            f_in.input.prev_index = fi
            f_in.input.pubkey = foreign_pub
            f_in.input.amount = f_sats
            f_in.input.token.category = token_tier.category
            f_in.input.token.amount = f_tok
            components.append(f_in.SerializeToString())
            self.chain.coins[f_txid_hex, fi] = (f_sats, f_tok)
        fbch_txid_b = (f_seq * 16 + 15).to_bytes(32, 'big')
        fbch_txid_hex = fbch_txid_b[::-1].hex()
        fbch_sats = token_tier.output_value * 12
        fbch_in = token_wallet.token_pb.Component(salt_commitment=bytes(32))
        fbch_in.input.prev_txid = fbch_txid_b
        fbch_in.input.prev_index = 0
        fbch_in.input.pubkey = foreign_pub
        fbch_in.input.amount = fbch_sats
        components.append(fbch_in.SerializeToString())
        self.chain.coins[fbch_txid_hex, 0] = (fbch_sats, 0)
        components += [component(address=a, sats=token_tier.output_value, token_amount=t)
                       for a, t in zip(change, tokens) if t]
        components.append(component(address=change[3], sats=plain_coin['value'] - 5000))
        for _ in range(11):
            components.append(component(address=foreign_addr, sats=token_tier.output_value, token_amount=q))
        tx, _ = tt.tx_from_components(components, bytes(32), token_tier)
        for inp in tx.inputs():
            inp['signatures'] = ['00' * 64 + '61']
        self.chain.coins[token_coin['prevout_hash'], token_coin['prevout_n']] = (token_coin['value'], amount)
        self.chain.broadcast_transaction2(tx)
        return tx

    def two_fusions_wallet(self, confirm=True):
        """Return (wallet, tx1, tx2) with two distinct CashTokenFusion rounds (2 fused token + 1 plain BCH each)."""
        wallet = self.wallet(tokens=((5 * Q, 800), (5 * Q, 800)), bch_coins=(110000, 110000))
        toks, bchs = wallet.get_utxos(tokens_only=True), wallet.get_utxos()
        tx1 = self.token_fusion_into(wallet, token_coin=toks[0], plain_coin=bchs[0], change_offset=0)
        tx2 = self.token_fusion_into(wallet, token_coin=toks[1], plain_coin=bchs[1], change_offset=4)
        if confirm:
            self.chain.confirm(tx1.txid())
            self.chain.confirm(tx2.txid())
        return wallet, tx1, tx2

    def started_fusions(self):
        started = []
        orig = token_wallet.TokenFusing.start_fusion

        def recording(manager, *args, **kwargs):
            f = orig(manager, *args, **kwargs)
            started.append(f)
            return f

        self.patch(token_wallet.TokenFusing, 'start_fusion', recording)
        return started

    def pass_after(self, clock, seconds, started):
        clock[0] += seconds
        before = len(started)
        self.one_pass()
        fusions = started[before:]
        for f in fusions:
            self.wait_until(lambda: f.status[0] in ('waiting', 'failed', 'complete'), 'fusion stalled')
        return fusions

    def daemon(self, network=True):
        return type('Daemon', (), {'network': self.chain if network else None})()
