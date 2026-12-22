#!/usr/bin/#!/usr/bin/env python3
#
# Electron Cash - a lightweight Bitcoin Cash client
# CashFusion - an advanced coin anonymizer
#
# Copyright (C) 2020 Mark B. Lundeberg
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
"""
Client-side fusion logic. See `class Fusion` for the main exposed API.

This module has no GUI dependency.
"""

from electroncash import networks, schnorr
from electroncash.bitcoin import public_key_from_private_key
from electroncash.i18n import _, ngettext, pgettext
from electroncash.util import format_satoshis, do_in_main_thread, PrintError, ServerError, TxHashMismatch, TimeoutException
from electroncash.wallet import Standard_Wallet, Multisig_Wallet, MultiXPubWallet, PrivateKeyMissing

from . import encrypt
from . import fusion_pb2 as pb
from . import pedersen
from .comms import send_pb, recv_pb, get_current_genesis_hash
from . import compatibility
from .connection import open_connection
from .conf import Conf
from .covert import CovertSubmitter, is_tor_port
from .protocol import Protocol
from .util import (FusionError, sha256, calc_initial_hash, calc_round_hash, size_of_input, size_of_output,
                   component_fee, gen_keypair, tx_from_components, rand_position)
from .validation import validate_proof_internal, ValidationError, check_input_electrumx

from google.protobuf.message import DecodeError

import copy
import itertools
import secrets
import sys
import threading
import time
import weakref
from collections import defaultdict
from contextlib import ExitStack
import math
from math import ceil

# used for tagging fusions in a way privately derived from wallet name
tag_seed = secrets.token_bytes(16)

# Safety limits to prevent loss of funds / limit fees:
# (Note that if we enter multiply into the same fusion, our limits apply
# separately for each "player".)
#
# Deny server that asks for more than this component feerate (sat/kbyte).
MAX_COMPONENT_FEERATE = 5000
# The largest 'excess fee' that we are willing to pay in a fusion (fees beyond
# those needed to pay for our components' inclusion)
MAX_EXCESS_FEE = 10000
# Even if the server allows more, put at most this many inputs+outputs+blanks
MAX_COMPONENTS = 40
# The largest total fee we are willing to pay (our contribution to transaction
# size should not exceed 7 kB even with 40 largest components).
MAX_FEE = MAX_COMPONENT_FEERATE * 7 + MAX_EXCESS_FEE

# For privacy reasons, don't submit less than this many distinct tx components.
# (distinct tx inputs, and tx outputs)
MIN_TX_COMPONENTS = 11


def can_fuse_from(wallet):
    """We can only fuse from wallets that are p2pkh, and where we are able
    to extract the private key."""
    return (not wallet.is_watching_only() and not wallet.is_hardware() and not isinstance(wallet, Multisig_Wallet)
            and wallet.can_fully_sign_for_all_addresses())


def can_fuse_to(wallet):
    """We can only fuse to wallets that are p2pkh with HD generation. We do
    *not* need the private keys."""
    return isinstance(wallet, (Standard_Wallet, MultiXPubWallet))



# Some internal stuff

# not cryptographically secure!
# we only use it to generate a few floating point numbers, with cryptographically secure seed.
from random import Random

def max_random_output_draw(scale):
    """Exact maximum `ceil(rng.expovariate(1.0 / scale))` reachable with Python's 53-bit Random."""
    return ceil(-math.log(math.ldexp(1.0, -53)) / (1.0 / scale))


def random_outputs_for_tier(rng, input_amount, scale, offset, max_count, allow_extra_change=False):
    """ Make up to `max_number` random output values, chosen using exponential
    distribution function. All parameters should be positive `int`s.

    None can be returned for expected types of failures, which will often occur
    when the input_amount is too small or too large, since it becomes uncommon
    to find a random assortment of values that satisfy the desired constraints.

    On success, this returns a list of length 1 to max_count, of non-negative
    integer values that sum up to exactly input_amount.

    The returned values will always exactly sum up to input_amount. This is done
    by renormalizing them, which means the actual effective `scale` will vary
    depending on random conditions.

    If `allow_extra_change` is passed (this is abnormal!) then this may return
    max_count+1 outputs; the last output will be the leftover change if all
    max_counts outputs were exhausted.
    """
    if input_amount < offset:
        return None

    lambd = 1./scale

    remaining = input_amount
    values = []  # list of fractional random values without offset
    for _ in range(max_count+1):
        val = rng.expovariate(lambd)
        # A ceil here makes sure rounding errors won't sometimes put us over the top.
        # Provided that scale is much larger than 1, the impact is negligible.
        remaining -= ceil(val) + offset
        if remaining < 0:
            break
        values.append(val)
    else:
        if allow_extra_change:
            result = [(round(v) + offset) for v in values[:-1]]
            result.append(input_amount - sum(result))
            return result
        # Fail because we would need too many outputs
        # (most likely, scale was too small)
        return None
    assert len(values) <= max_count

    if not values:
        # Our first try put us over the limit, so we have nothing to work with.
        # (most likely, scale was too large)
        return None

    desired_random_sum = input_amount - len(values) * offset
    assert desired_random_sum >= 0

    # Now we need to rescale and round the values so they fill up the desired.
    # input amount exactly. We perform rounding in cumulative space so that the
    # sum is exact, and the rounding is distributed fairly.
    cumsum = list(itertools.accumulate(values))
    rescale = desired_random_sum / cumsum[-1]
    normed_cumsum = [round(rescale * v) for v in cumsum]
    assert normed_cumsum[-1] == desired_random_sum

    differences = ((a - b) for a,b in zip(normed_cumsum, itertools.chain((0,),normed_cumsum)))
    result = [(offset + d) for d in differences]
    assert sum(result) == input_amount

    return result

def gen_components(num_blanks, inputs, outputs, feerate):
    """
    Generate a full set of fusion components, commitments, keys, and proofs.

    count: int
    inputs: dict of {(prevout_hash, prevout_n): (pubkey, integer value in sats)}
    outputs: list of [(value, addr), (value, addr) ...]
    feerate: int (sat/kB)

    Returns:
        list of InitialCommitment,
        list of component original indices (inputs then outputs then blanks),
        list of serialized Component,
        list of Proof,
        list of communication privkey,
        Pedersen amount for total, (== excess fee)
        Pedersen nonce for total,
    """
    assert num_blanks >= 0

    components = []
    for (phash, pn), (pubkey, value) in inputs:
        fee = component_fee(size_of_input(pubkey), feerate)
        comp = pb.Component()
        comp.input.prev_txid = bytes.fromhex(phash)[::-1]
        comp.input.prev_index = pn
        comp.input.pubkey = pubkey
        comp.input.amount = value
        components.append((comp, +value-fee))
    for value, addr in outputs:
        script = addr.to_script()
        fee = component_fee(size_of_output(script), feerate)
        comp = pb.Component()
        comp.output.scriptpubkey = script
        comp.output.amount = value
        components.append((comp, -value-fee))
    for _ in range(num_blanks):
        comp = pb.Component(blank={})
        components.append((comp, 0))

    return commit_components(components, pb)


def commit_components(components, messages):
    """Commit (component, contribution) pairs and return the partial proofs in commitment order."""
    results = []
    sum_nonce = sum_amounts = 0
    for index, (comp, amount) in enumerate(components):
        salt = secrets.token_bytes(32)
        comp.salt_commitment = sha256(salt)
        blob = comp.SerializeToString()
        point = Protocol.PEDERSEN.commit(amount)
        sum_nonce += point.nonce
        sum_amounts += amount

        privkey, _, pubkey = gen_keypair()
        commitment = messages.InitialCommitment(salted_component_hash=sha256(salt + blob),
                                                amount_commitment=point.P_uncompressed,
                                                communication_key=pubkey)
        proof = messages.Proof(salt=salt, pedersen_nonce=int(point.nonce).to_bytes(32, 'big'))
        results.append((commitment.SerializeToString(), index, blob, proof, privkey))

    results.sort(key=lambda row: row[0])
    return zip(*results), sum_amounts, int(sum_nonce % pedersen.order).to_bytes(32, 'big')


class Fusion(threading.Thread, PrintError):
    """ Represents a single connection to the fusion server and a fusion attempt.
    This happens in its own thread, in the background.

    Usage:

    1. Create Fusion object.
    2. Use add_coins* methods to add inputs.
    3. Call .start() -- this will connect, register, and fuse.
    4. To request stopping the fusion before completion, call .stop(). then wait
       for the thread to stop (call .join() to wait). This may take some time.
    """
    stopping=False
    stopping_if_not_running=False
    max_outputs = None
    max_rounds = None  # optional cap on consecutive failed rounds (None = unlimited, alpha13 default)
    status=('setup', None) # will always be 2-tuple; second param has extra details
    wire = pb
    protocol_version = Protocol.VERSION  # announced in ClientHello (overridden by TokenFusion)
    POST_SIGN_RECONCILE_WAIT = 5.0

    # Subclasses (e.g. TokenFusion) require all selected inputs to remain confirmed.
    require_confirmed_inputs = False

    def __init__(self, plugin, target_wallet, server_host, server_port, server_ssl, tor_host, tor_port):
        super().__init__()

        assert can_fuse_to(target_wallet)
        self.weak_plugin = weakref.ref(plugin)
        self.target_wallet = target_wallet
        self.network = target_wallet.network
        assert self.network

        self.server_host = server_host
        self.server_port = server_port
        self.server_ssl = server_ssl
        self.tor_host = tor_host
        self.tor_port = tor_port

        self.coins = dict() # full input info
        self.keypairs = dict()
        self.outputs = []
        # for detecting spends (and finally unfreezing coins) we remember for each wallet:
        # - which coins we have from that wallet ("txid:n"),
        # - which coin txids we have, and
        # - which txids we've already scanned for spends of our coins.
        self.source_wallet_info = defaultdict(lambda:(set(), set(), set()))
        self.distinct_inputs = 0
        self.roundcount = 0
        self.txid = None  # set iff completed ok
        self._signed_txid = None  # exact signed txid once signatures are assembled
        self._signatures_sent = False  # True while signatures were submitted and round outcome is uncertain
        self._sig_gate_lock = threading.Lock()
        self._sig_gate_cond = threading.Condition(self._sig_gate_lock)
        self._sig_gate_open = False
        self._sig_inflight = 0
        self._sig_inflight_conns = {}
        self._comp_gate_lock = threading.Lock()
        self._comp_gate_cond = threading.Condition(self._comp_gate_lock)
        self._comp_gate_open = False
        self._comp_inflight = 0
        self._comp_inflight_conns = {}
        self._transport_lock = threading.Lock()
        self._stop_lock = threading.RLock()
        self._checked_history_gen = {}  # wallet -> last observed _tx_history_generation

    @property
    def strong_plugin(self):
        return self.weak_plugin and self.weak_plugin()

    def add_coins(self, coins, keypairs):
        """ Add given P2PKH coins to be used as inputs in a fusion.

        - coins: dict of {(prevout_hash, prevout_n): (bytes pubkey, integer value in sats)}

        - keypairs: dict of {hex pubkey: (32-byte secret, compressed_bool)}
        """
        assert self.status[0] in ('setup', 'connecting')  # (connecting: once the server's parameters are known)
        for hpub, priv in keypairs.items():
            assert isinstance(hpub, str)
            assert isinstance(priv, tuple) and len(priv) == 2
            sec, compressed = priv
            assert isinstance(sec, bytes) and len(sec) == 32
        self.keypairs.update(keypairs)
        for coin, (pub, value) in coins.items():
            assert pub[0] in (2,3,4), "expecting a realized pubkey"
            assert coin not in self.coins, "already added"
            assert pub.hex() in self.keypairs, f"missing private key for {pub.hex()}"
        self.coins.update(coins)

    def add_coins_from_wallet(self, wallet, password, coins):
        """
        Add coins from given wallet. `coins` should be an iterable like that
        returned from `wallet.get_utxos`. No checks are done that the coins are
        unfrozen, confirmed, matured, etc...

        The coins will be set to frozen in the wallet, and a subsequent call to
        `clear_coins` will unfreeze them. Once the fusion is started using
        .start(), it is guaranteed to unfreeze the coins when it finishes. But,
        if the wallet is closed first or crashes then coins will remain frozen.
        """
        assert can_fuse_from(wallet)
        if len(self.source_wallet_info) >= 5 and wallet not in self.source_wallet_info:
            raise RuntimeError("too many source wallets")
        if not hasattr(wallet, 'cashfusion_tag'):
            wallet.cashfusion_tag = sha256(tag_seed + wallet.diagnostic_name().encode())[:20]
        from . import token_wallet
        identities = token_wallet.identity_outpoints(wallet)
        coins = list(coins)
        for c in coins:
            if (c['prevout_hash'], c['prevout_n']) in identities:
                raise FusionError('a BCMR token identity output cannot be fused')
        xpubkeys_set = set()
        for c in coins:
            wallet.add_input_info(c)
            xpubkey, = c['x_pubkeys']
            xpubkeys_set.add(xpubkey)

        # get private keys and convert x_pubkeys to real pubkeys
        keypairs = dict()
        pubkeys = dict()
        pubkeys_missing_privkeys = set()  # For MultiXPubWallet
        for xpubkey in xpubkeys_set:
            derivation = wallet.keystore.get_pubkey_derivation(xpubkey)
            try:
                privkey = wallet.keystore.get_private_key(derivation, password)
            except PrivateKeyMissing:
                # This branch is here in case we ever decide to support MultiXPubWallet with missing privkeys
                pubkeys_missing_privkeys.add(xpubkey)
                continue
            pubkeyhex = public_key_from_private_key(*privkey)
            pubkey = bytes.fromhex(pubkeyhex)
            keypairs[pubkeyhex] = privkey
            pubkeys[xpubkey] = pubkey

        coindict = {(c['prevout_hash'], c['prevout_n']): (pubkeys[c['x_pubkeys'][0]], c['value'])
                    for c in coins
                    if c['x_pubkeys'][0] not in pubkeys_missing_privkeys}
        self.add_coins(coindict, keypairs)

        coinstrs = set(t + ':' + str(i) for t,i in coindict)
        txids = set(t for t,i in coindict)
        self.source_wallet_info[wallet][0].update(coinstrs)
        self.source_wallet_info[wallet][1].update(txids)
        wallet.set_frozen_coin_state(coinstrs, True, temporary = True)
        self.notify_coins_ui(wallet)

    def check_coins(self):
        from . import token_wallet
        checked_gen = getattr(self, '_checked_history_gen', None)
        require_conf = getattr(self, 'require_confirmed_inputs', False)
        for wallet, (coins, mytxids, checked_txids) in self.source_wallet_info.items():
            with wallet.lock:
                hist_gen = getattr(wallet, '_tx_history_generation', 0)
                if checked_gen is not None and checked_gen.get(wallet) != hist_gen:
                    checked_txids.clear()
                    checked_gen[wallet] = hist_gen
                wallet_keys = wallet.transactions.keys()
                if hist_gen > 0 and checked_gen is not None and len(wallet_keys) == len(checked_txids):
                    txids_to_scan = ()
                else:
                    txids_to_scan = wallet_keys - checked_txids
                for txid in txids_to_scan:
                    txi = wallet.txi.get(txid, None)
                    if not txi:
                        continue
                    txspends = (c for addrtxi in txi.values() for c,v in addrtxi)
                    spent = coins.intersection(txspends)
                    if spent:
                        raise FusionError(f"input spent: {spent.pop()} spent in {txid}")

                identities = token_wallet.identity_outpoints(wallet)
                get_tx_height = getattr(wallet, 'get_tx_height', None) if require_conf else None
                perm_frozen = getattr(wallet, 'frozen_coins', ())
                frozen_addrs = getattr(wallet, 'frozen_addresses', ())
                is_immature_cb = getattr(wallet, 'is_coinbase_height_immature', None)
                mempool_height = wallet.get_local_height() + 1 if (is_immature_cb is not None and hasattr(wallet, 'get_local_height')) else None
                get_addr_utxo = getattr(wallet, 'get_addr_utxo', None)
                addr_utxo_ops = {}
                for coin_str in coins:
                    txid, n_str = coin_str.rsplit(':', 1)
                    n = int(n_str)
                    if (txid, n) in identities:
                        raise FusionError(f"input is a BCMR token identity output: {coin_str}")
                    if coin_str in perm_frozen:
                        raise FusionError(f"input frozen: {coin_str}")
                    owner_addr = None
                    is_cb = False
                    if hasattr(wallet, 'txo'):
                        txo_addrs = wallet.txo.get(txid)
                        if txo_addrs:
                            for addr, outs in txo_addrs.items():
                                for idx, _v, cb_flag in outs:
                                    if idx == n:
                                        owner_addr = addr
                                        is_cb = bool(cb_flag)
                                        break
                                if owner_addr is not None:
                                    break
                        if owner_addr is None:
                            raise FusionError(f"input missing: {coin_str}")
                        if owner_addr in frozen_addrs:
                            raise FusionError(f"input address frozen: {coin_str}")
                        if get_addr_utxo is not None:
                            live_ops = addr_utxo_ops.get(owner_addr)
                            if live_ops is None:
                                live_ops = {f"{u['prevout_hash']}:{u['prevout_n']}"
                                            for u in get_addr_utxo(owner_addr).values()}
                                addr_utxo_ops[owner_addr] = live_ops
                            if coin_str not in live_ops:
                                raise FusionError(f"input spent: {coin_str}")
                    if get_tx_height is not None:
                        height_info = get_tx_height(txid)
                        height = height_info[0] if isinstance(height_info, tuple) else height_info
                        if not isinstance(height, int) or height <= 0:
                            raise FusionError(f"input unconfirmed: {coin_str}")
                        if is_cb and is_immature_cb is not None and mempool_height is not None and is_immature_cb(height, mempool_height):
                            raise FusionError(f"input coinbase immature: {coin_str}")
                self._check_extra_coins_locked(wallet, coins, identities)
                if txids_to_scan:
                    checked_txids.update(txids_to_scan)
                missing = mytxids - wallet_keys
                if missing:
                    raise FusionError(f"input missing: {missing.pop()}")

    def _check_extra_coins_locked(self, wallet, coins, identities):
        """Subclass hook for additional wallet-state validation under wallet.lock."""
        pass

    def clear_coins(self):
        """ Clear the inputs list and release frozen coins. """
        for wallet, (coins, mytxids, checked_txids) in self.source_wallet_info.items():
            wallet.set_frozen_coin_state(coins, False)
            self.notify_coins_ui(wallet)
        self.source_wallet_info.clear() # save some memory as the checked_txids set can be big
        self.coins.clear()
        self.keypairs.clear()

    def notify_coins_ui(self, wallet):
        strong_plugin = self.strong_plugin  # property get from self.weak_plugin
        if strong_plugin:
            strong_plugin.update_coins_ui(wallet)

    def notify_server_status(self, b, tup=None):
        '''True means server is good, False it's bad. This ultimately makes
        its way to the UI to tell the user there is a connectivity or other
        problem. '''
        strong_plugin = self.strong_plugin  # hold strong ref for duration of function
        if strong_plugin:
            if not isinstance(tup, (tuple, list)) or len(tup) != 2:
                tup = "Ok" if b else "Error", ''
            strong_plugin.notify_server_status(b, tup)

    def notify_donation_address(self, address):
        strong_plugin = self.strong_plugin
        if strong_plugin:
            strong_plugin.set_remote_donation_address(address)

    def tx_label_prefix(self):
        return "CashFusion"

    def start(self, inactive_timeout = None):
        if inactive_timeout is None:
            self.inactive_time_limit = None
        else:
            self.inactive_time_limit = time.monotonic() + inactive_timeout
        assert self.coins
        super().start()

    def run(self):
        server_connected_and_greeted = False
        suppress_server_error = False
        try:
            try:
                compatibility.check()
            except RuntimeError as e:
                raise FusionError("Incompatible: " + str(e))
            if (self.tor_host is not None and self.tor_port is not None
                    and not is_tor_port(self.tor_host, self.tor_port)):
                raise FusionError(f"Can't connect to Tor proxy at {self.tor_host}:{self.tor_port}")

            suppress_server_error = True
            self.check_stop(running = False)
            self.check_coins()
            suppress_server_error = False

            # Connect to the server
            self.status = ('connecting', '')
            try:
                self.connection = self.open_server_connection()
            except OSError as e:
                self.print_error("Connect failed:", repr(e))
                sslstr = ' SSL ' if self.server_ssl else ''
                raise FusionError(f'Could not connect to {sslstr}{self.server_host}:{self.server_port}') from e

            with self.connection:
                # Version check and download server params.
                self.greet()

                server_connected_and_greeted = True
                self.notify_server_status(True)

                # In principle we can hook a pause in here -- user can insert coins after seeing server params.
                self.choose_coins()

                if not self.coins:
                    raise FusionError('Started with no coins')
                self.allocate_outputs()

                # In principle we can hook a pause in here -- user can tweak tier_outputs, perhaps cancelling some unwanted tiers.

                # Register for tiers, wait for a pool.
                self.register_and_wait()

                # launch the covert submitter
                covert = self.start_covert()
                try:
                    # Pool started. Keep running rounds until fail or complete.
                    while True:
                        self.roundcount += 1
                        if self.max_rounds is not None and self.roundcount > self.max_rounds:
                            raise FusionError('too many failed rounds')
                        if self.run_round(covert):
                            break
                finally:
                    covert.stop()

            self.status = ('complete', 'time_wait')

            # The server has told us the fusion is complete but we might not
            # have seen the tx show up in our wallets. So we can't unfreeze
            # coins or unreserve addresses yet, else they might be used in
            # another fusion. Wait up to a minute for this to happen.
            wallets = set(self.source_wallet_info.keys())
            wallets.add(self.target_wallet)
            for _ in range(60):
                if self.stopping:
                    break # not an error
                for w in wallets:
                    if self.txid not in w.transactions:
                        break
                else:
                    break
                time.sleep(1)

            self.status = ('complete', 'txid: ' + self.txid)
        except FusionError as err:
            self.print_error('Failed: {}'.format(err))
            self.status = ('failed', err.args[0] if err.args else 'Unknown error')
        except Exception as exc:
            import traceback
            traceback.print_exc(file=sys.stderr)
            self.status = ('failed', 'Exception {}: {}'.format(type(exc).__name__, exc))
        finally:
            self._close_comp_gate()
            sigs_exposed = self._close_sig_gate()
            self.clear_coins()
            if self.status[0] != 'complete':
                if not sigs_exposed:
                    # Only unreserve output addresses if no transaction signatures were ever exposed.
                    # Once signatures have been distributed, a delayed or third-party broadcast can
                    # still land on-chain even after a negative result, timeout, or disconnect.
                    for amount, addr in self.outputs:
                        self.target_wallet.unreserve_change_address(addr)
                if (not server_connected_and_greeted and not suppress_server_error
                        and not (self.stopping or self.stopping_if_not_running)):
                    self.notify_server_status(False, self.status)

    def _ensure_transport_lock(self):
        lock = getattr(self, '_transport_lock', None)
        if lock is None:
            lock = self._transport_lock = threading.Lock()
        return lock

    @staticmethod
    def _close_conns(conns):
        for conn in conns:
            close_fn = getattr(conn, 'close', None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

    def _cancel_all_transports(self):
        """Atomically block new component/signature transport admission and close active sends.

        Uses only leaf `_transport_lock` (never `wallet.lock` or gate condition locks), so
        hard `Fusion.stop()` can safely run from callers holding `wallet.lock`.
        """
        with self._ensure_transport_lock():
            self._comp_gate_open = False
            self._sig_gate_open = False
            conns = []
            for attr in ('_comp_inflight_conns', '_sig_inflight_conns'):
                conns_map = getattr(self, attr, None)
                if conns_map:
                    conns.extend(conns_map.values() if isinstance(conns_map, dict) else conns_map)
            self._close_conns(conns)

    def _ensure_comp_gate_cond(self):
        cond = getattr(self, '_comp_gate_cond', None)
        if cond is not None:
            return cond
        lock = getattr(self, '_comp_gate_lock', None)
        if lock is None:
            lock = self._comp_gate_lock = threading.Lock()
        cond = self._comp_gate_cond = threading.Condition(lock)
        if not hasattr(self, '_comp_inflight'):
            self._comp_inflight = 0
        if not hasattr(self, '_comp_inflight_conns'):
            self._comp_inflight_conns = {}
        return cond

    def _close_comp_gate(self, drain_timeout=None):
        """Close component admission and cancel/drain any in-flight component sends without disturbing idle sockets."""
        comp_gate_lock = getattr(self, '_comp_gate_lock', None)
        if comp_gate_lock is None:
            with self._ensure_transport_lock():
                self._comp_gate_open = False
            return
        cond = getattr(self, '_comp_gate_cond', None)
        ctx = cond if cond is not None else comp_gate_lock
        if drain_timeout is None:
            drain_timeout = Protocol.COVERT_SUBMIT_TIMEOUT
        tlock = self._ensure_transport_lock()
        with ctx:
            with tlock:
                self._comp_gate_open = False
                if getattr(self, '_comp_inflight', 0) > 0:
                    conns_map = getattr(self, '_comp_inflight_conns', {})
                    self._close_conns(tuple(conns_map.values() if isinstance(conns_map, dict) else conns_map))
            if cond is not None and getattr(self, '_comp_inflight', 0) > 0:
                deadline = time.monotonic() + drain_timeout
                while getattr(self, '_comp_inflight', 0) > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    if not cond.wait(rem):
                        break
            if getattr(self, '_comp_inflight', 0) > 0:
                with tlock:
                    conns_map = getattr(self, '_comp_inflight_conns', {})
                    self._close_conns(tuple(conns_map.values() if isinstance(conns_map, dict) else conns_map))

    def _ensure_sig_gate_cond(self):
        cond = getattr(self, '_sig_gate_cond', None)
        if cond is not None:
            return cond
        lock = getattr(self, '_sig_gate_lock', None)
        if lock is None:
            lock = self._sig_gate_lock = threading.Lock()
        cond = self._sig_gate_cond = threading.Condition(lock)
        if not hasattr(self, '_sig_inflight'):
            self._sig_inflight = 0
        if not hasattr(self, '_sig_inflight_conns'):
            self._sig_inflight_conns = {}
        return cond

    def _close_sig_gate(self, drain_timeout=None):
        """Close signature admission, cancel/drain any in-flight transport sends, and return exposure state."""
        sig_gate_lock = getattr(self, '_sig_gate_lock', None)
        if sig_gate_lock is None:
            with self._ensure_transport_lock():
                self._sig_gate_open = False
            return bool(getattr(self, '_signatures_sent', False)
                        or self._signed_txid is not None
                        or getattr(self, '_sig_inflight', 0) > 0)
        cond = getattr(self, '_sig_gate_cond', None)
        ctx = cond if cond is not None else sig_gate_lock
        if drain_timeout is None:
            drain_timeout = Protocol.COVERT_SUBMIT_TIMEOUT
        tlock = self._ensure_transport_lock()
        with ctx:
            with tlock:
                self._sig_gate_open = False
                if getattr(self, '_sig_inflight', 0) > 0:
                    conns_map = getattr(self, '_sig_inflight_conns', {})
                    self._close_conns(tuple(conns_map.values() if isinstance(conns_map, dict) else conns_map))
            if cond is not None and getattr(self, '_sig_inflight', 0) > 0:
                deadline = time.monotonic() + drain_timeout
                while getattr(self, '_sig_inflight', 0) > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    if not cond.wait(rem):
                        break
            if getattr(self, '_sig_inflight', 0) > 0:
                with tlock:
                    conns_map = getattr(self, '_sig_inflight_conns', {})
                    self._close_conns(tuple(conns_map.values() if isinstance(conns_map, dict) else conns_map))
            return bool(getattr(self, '_signatures_sent', False)
                        or self._signed_txid is not None
                        or getattr(self, '_sig_inflight', 0) > 0)

    def stop(self, reason = 'stopped', not_if_running = False):
        lock = getattr(self, '_stop_lock', None)
        if lock is not None:
            lock.acquire()
        try:
            if not_if_running:
                if self.stopping or self.stopping_if_not_running:
                    return
                self.stop_reason = reason
                self.stopping_if_not_running = True
                return
            if not self.stopping:
                self.stop_reason = reason
                self.stopping = True
            # note the reason is only overwritten if we were not already stopping this way.
        finally:
            if lock is not None:
                lock.release()
        # Hard stop: serialize gate closure and active transport cancellation before returning.
        self._cancel_all_transports()

    def check_stop(self, running=True):
        """ Gets called occasionally from fusion thread to allow a stop point. """
        lock = getattr(self, '_stop_lock', None)
        if lock is not None:
            with lock:
                if self.stopping or (not running and self.stopping_if_not_running):
                    raise FusionError(self.stop_reason)
        elif self.stopping or (not running and self.stopping_if_not_running):
            raise FusionError(self.stop_reason)

    def _begin_running(self, status_msg='Setting up Tor connections'):
        """Atomically honor any pending soft-stop ONCE when transitioning from waiting to running.

        If already in the 'running' state, only hard stops (`running=True`) are enforced.
        """
        lock = getattr(self, '_stop_lock', None)
        if lock is not None:
            with lock:
                already_running = self.status[0] == 'running'
                if self.stopping or (not already_running and self.stopping_if_not_running):
                    raise FusionError(self.stop_reason)
                self.status = ('running', status_msg)
        else:
            already_running = self.status[0] == 'running'
            if self.stopping or (not already_running and self.stopping_if_not_running):
                raise FusionError(self.stop_reason)
            self.status = ('running', status_msg)

    def recv(self, *expected_msg_names, timeout=None):
        submsg, mtype = recv_pb(self.connection, self.wire.ServerMessage, 'error', *expected_msg_names, timeout=timeout)

        if mtype == 'error':
            raise FusionError('server error: {!r}'.format(submsg.message))

        return submsg

    def send(self, submsg, timeout=None):
        # Token rounds also use unmodified alpha13 submessages.
        wrapper = self.wire.ClientMessage
        if submsg.DESCRIPTOR not in wrapper._messagedescriptor_names:
            wrapper = pb.ClientMessage
        send_pb(self.connection, wrapper, submsg, timeout=timeout)

    ## Rough phases of protocol

    def greet(self,):
        self.print_error('greeting server')
        self.send(pb.ClientHello(version=self.protocol_version, genesis_hash=get_current_genesis_hash()))
        reply = self.server_hello = self.recv('serverhello')
        self.num_components = reply.num_components
        self.component_feerate = reply.component_feerate
        self.min_excess_fee = reply.min_excess_fee
        self.max_excess_fee = reply.max_excess_fee
        self.available_tiers = tuple(reply.tiers)
        self.notify_donation_address(reply.donation_address)

        # Enforce some sensible limits, in case server is crazy
        if self.component_feerate > MAX_COMPONENT_FEERATE:
            raise FusionError('excessive component feerate from server')
        if self.min_excess_fee > 400:
            # note this threshold should be far below MAX_EXCESS_FEE
            raise FusionError('excessive min excess fee from server')
        if self.min_excess_fee > self.max_excess_fee:
            raise FusionError('bad config on server: fees')
        if self.num_components < MIN_TX_COMPONENTS * 1.5:
            raise FusionError('bad config on server: num_components')

    def allocate_outputs(self,):
        assert self.status[0] in ('setup', 'connecting')

        # fix the input selection
        self.inputs = tuple(self.coins.items())
        num_inputs = len(self.inputs)

        maxcomponents = min(self.num_components, MAX_COMPONENTS)
        max_outputs = maxcomponents - num_inputs
        if max_outputs < 1:
            raise FusionError('Too many inputs (%d >= %d)'%(num_inputs, maxcomponents))

        if self.max_outputs is not None:
            assert self.max_outputs >= 1
            max_outputs = min(self.max_outputs, max_outputs)

        # For obfuscation, when there are few distinct inputs we want to have many
        # outputs.
        # Calculate the number of distinct inputs as the number of distinct pubkeys
        # (i.e. extra inputs from same address don't count as distinct)
        num_distinct = len(set(pub for (_,_), (pub,_) in self.inputs))
        min_outputs = max(MIN_TX_COMPONENTS - num_distinct, 1)
        if max_outputs < min_outputs:
            raise FusionError('Too few distinct inputs selected (%d); cannot satisfy output count constraint (>=%d, <=%d)'%(num_distinct, min_outputs, max_outputs))

        # how much input value do we bring to the table (after input & player fees)
        sum_inputs_value = sum(v for (_,_), (p,v) in self.inputs)
        input_fees = sum(component_fee(size_of_input(p), self.component_feerate) for (_,_), (p,v) in self.inputs)
        avail_for_outputs = (sum_inputs_value
                             - input_fees
                             - self.min_excess_fee)

        # each P2PKH output will need at least this much allocated to it.
        fee_per_output = component_fee(34, self.component_feerate)
        offset_per_output = Protocol.MIN_OUTPUT + fee_per_output

        if avail_for_outputs < offset_per_output:
            # our input amounts are so small that we can't even manage a single output.
            raise FusionError('Selected inputs had too little value')

        rng = Random()
        rng.seed(secrets.token_bytes(32))

        tier_outputs = {}
        excess_fees = {}
        for scale in self.available_tiers:
            ### Fuzzing fee range selection ###
            # To keep privacy at higher tiers, we need to randomize our input-output
            # linkage somehow, which means throwing away some sats as extra fees beyond
            # the minimum requirement.

            # Just use (tier / 10^6) as fuzzing range. For a 10 BCH tier this means
            # randomly overpaying fees of 0 to 1000 sats.
            fuzz_fee_max = scale // 1000000

            ### End fuzzing fee range selection ###

            # Now choose a random fuzz fee. Uniform random is best for obfuscation.
            # But before we do, there is a maximum fuzzing fee that is admitted by server, and
            # a safety maximum that we have ourselves.
            fuzz_fee_max_reduced = min(fuzz_fee_max,
                                       MAX_EXCESS_FEE - self.min_excess_fee,
                                       self.max_excess_fee - self.min_excess_fee)
            assert fuzz_fee_max_reduced >= 0
            fuzz_fee = secrets.randbelow(fuzz_fee_max_reduced + 1)
            assert fuzz_fee <= fuzz_fee_max_reduced and fuzz_fee_max_reduced <= fuzz_fee_max

            reduced_avail_for_outputs = avail_for_outputs - fuzz_fee
            if reduced_avail_for_outputs < offset_per_output:
                continue

            outputs = random_outputs_for_tier(rng, reduced_avail_for_outputs, scale, offset_per_output, max_outputs)
            if not outputs or len(outputs) < min_outputs:
                # this tier is no good for us.
                continue
            # subtract off the per-output fees that we provided for, above.
            outputs = tuple(o - fee_per_output for o in outputs)

            assert len(self.inputs) + len(outputs) <= MAX_COMPONENTS
            excess_fees[scale] = sum_inputs_value - input_fees - reduced_avail_for_outputs
            tier_outputs[scale] = outputs

        self.tier_outputs = tier_outputs
        self.print_error(f"Possible tiers: {tier_outputs}")

        # remember these for safety check later on
        self.safety_sum_in = sum_inputs_value
        self.safety_excess_fees = excess_fees

    def register_and_wait(self,):
        tier_outputs = self.tier_outputs
        tiers_sorted = sorted(tier_outputs.keys())

        if not tier_outputs:
            raise FusionError('No outputs available at any tier (selected inputs were too small / too large).')

        self.print_error(f'registering for tiers: {tiers_sorted}')

        tags = []
        for wallet in self.source_wallet_info:
            selffuse = Conf(wallet).self_fuse_players
            tags.append(pb.JoinPools.PoolTag(id = wallet.cashfusion_tag, limit = selffuse))

        ## Join waiting pools
        self.check_stop(running=False)
        self.check_coins()
        self.send(pb.JoinPools(tiers = tiers_sorted, tags=tags))

        self.status = ('waiting', 'Registered for tiers')

        # make nicer strings for UI
        tiers_strings = {t: '{:.8f}'.format(t * 1e-8).rstrip('0') for t, s in tier_outputs.items()}

        while True:
            # We should get a status update every 5 seconds.
            msg = self.recv('tierstatusupdate', 'fusionbegin', timeout=10)

            if isinstance(msg, pb.FusionBegin):
                break

            self.check_stop(running=False)
            self.check_coins()

            assert isinstance(msg, pb.TierStatusUpdate)

            statuses = msg.statuses
            maxfraction = 0.
            maxtiers = []
            besttime = None
            besttimetier = None
            for t,s in statuses.items():
                try:
                    frac = s.players / s.min_players
                except ZeroDivisionError:
                    frac = -1.
                if frac >= maxfraction:
                    if frac > maxfraction:
                        maxfraction = frac
                        maxtiers.clear()
                    maxtiers.append(t)
                if s.HasField('time_remaining'):
                    tr = s.time_remaining
                    if besttime is None or tr < besttime:
                        besttime = tr
                        besttimetier = t

            maxtiers = set(maxtiers)

            display_best = []
            display_mid = []
            display_queued = []
            for t in tiers_sorted:
                try:
                    ts = tiers_strings[t]
                except KeyError:
                    raise FusionError('server reported status on tier we are not registered for')
                if t in statuses:
                    if t == besttimetier:
                        display_best.insert(0, '**' + ts + '**')
                    elif t in maxtiers:
                        display_best.append('[' + ts + ']')
                    else:
                        display_mid.append(ts)
                else:
                    display_queued.append(ts)

            parts = []
            if display_best or display_mid:
                parts.append(_("Tiers:") + ' ' + ', '.join(display_best + display_mid))
            if display_queued:
                parts.append(_("Queued:") + ' ' + ', '.join(display_queued))
            tiers_string = ' '.join(parts)

            if besttime is None and self.inactive_time_limit is not None:
                if time.monotonic() > self.inactive_time_limit:
                    raise FusionError('stopping due to inactivity')

            if besttime is not None:
                self.status = ('waiting', 'Starting in {}s. {}'.format(besttime, tiers_string))
            elif maxfraction >= 1:
                self.status = ('waiting', 'Starting soon. {}'.format(tiers_string))
            elif display_best or display_mid:
                self.status = ('waiting', '{:d}% full. {}'.format(round(maxfraction*100), tiers_string))
            else:
                self.status = ('waiting', tiers_string)

        assert isinstance(msg, pb.FusionBegin)
        self._begin_running('Preparing fusion round')
        self.check_coins()
        # Record the time we got FusionBegin. Later in run_round we will check that the
        # first round comes at a very particular time relative to this message.
        self.t_fusionbegin = time.monotonic()

        # Check the server's declared unix time, which will be committed.
        clock_mismatch = msg.server_time - time.time()
        if abs(clock_mismatch) > Protocol.MAX_CLOCK_DISCREPANCY:
            raise FusionError(f"Clock mismatch too large: {clock_mismatch:+.3f}.")

        self.tier = msg.tier
        self.covert_domain_b = msg.covert_domain
        self.covert_port = msg.covert_port
        self.covert_ssl = msg.covert_ssl
        self.begin_time = msg.server_time

        self.last_hash = calc_initial_hash(self.tier, msg.covert_domain, msg.covert_port, msg.covert_ssl, msg.server_time)

        out_amounts = tier_outputs[self.tier]
        out_addrs = self.target_wallet.reserve_change_addresses(len(out_amounts), temporary=True)
        self.reserved_addresses = out_addrs
        self.outputs = list(zip(out_amounts, out_addrs))
        self.safety_excess_fee = self.safety_excess_fees[self.tier]
        self.print_error(f"starting fusion rounds at tier {self.tier}: {len(self.inputs)} inputs and {len(self.outputs)} outputs")

    def start_covert(self, ):
        self._begin_running('Setting up Tor connections')
        try:
            covert_domain = self.covert_domain_b.decode('ascii')
        except:
            raise FusionError('badly encoded covert domain')
        covert = CovertSubmitter(covert_domain, self.covert_port, self.covert_ssl, self.tor_host, self.tor_port, self.num_components, Protocol.COVERT_SUBMIT_WINDOW, Protocol.COVERT_SUBMIT_TIMEOUT)
        try:
            covert.schedule_connections(self.t_fusionbegin, Protocol.COVERT_CONNECT_WINDOW, Protocol.COVERT_CONNECT_SPARES, Protocol.COVERT_CONNECT_TIMEOUT)

            # loop until a just a bit before we're expecting startround, watching for status updates
            tend = self.t_fusionbegin + (Protocol.WARMUP_TIME - Protocol.WARMUP_SLOP - 1)
            while time.monotonic() < tend:
                num_connected = sum(1 for s in covert.slots if s.covconn.connection is not None)
                num_spare_connected = sum(1 for c in tuple(covert.spare_connections) if c.connection is not None)
                self.status = ('running', f'Setting up Tor connections ({num_connected}+{num_spare_connected} out of {self.num_components})')
                time.sleep(1)

                covert.check_ok()
                self.check_stop()
                self.check_coins()

        except:
            covert.stop()
            raise

        return covert

    # --- Protocol hooks (overridden by TokenFusion) ---

    def open_server_connection(self):
        return open_connection(self.server_host, self.server_port, conn_timeout=5.0, default_timeout=5.0, ssl=self.server_ssl)

    def choose_coins(self):
        """Called when the server has been greeted and its parameters are known,
        before the coins are looked at. A subclass may add its coins here."""

    def funds_recheck(self):
        """ Safety against funds loss: re-check our calculations for consistency and
        impose sanity limits. Returns (sum of my inputs, my total fee, my excess fee). """
        input_fees = sum(component_fee(size_of_input(p), self.component_feerate) for (_,_), (p,v) in self.inputs)
        output_fees = len(self.outputs) * component_fee(34, self.component_feerate)
        sum_in = sum(amt for (_, _), (pub, amt) in self.inputs)
        sum_out = sum(amt for amt, addr in self.outputs)
        total_fee = sum_in - sum_out
        excess_fee = total_fee - input_fees - output_fees
        safeties = (
                sum_in     == self.safety_sum_in,
                excess_fee == self.safety_excess_fee,
                excess_fee <= MAX_EXCESS_FEE,
                total_fee  <= MAX_FEE,
                )
        if not all(safeties):
            # Don't use assert for funds-loss check. We want this check active always.
            raise RuntimeError(f"(BUG!) Funds re-check failed -- aborting for safety. {safeties}")
        return sum_in, total_fee, excess_fee

    def gen_components(self, num_blanks):
        return gen_components(num_blanks, self.inputs, self.outputs, self.component_feerate)

    def check_commitments(self, all_commitments, mycommitments):
        """ A look at the full commitment list before components/blame. Nothing here. """

    def check_components(self, all_components, mycomponents, all_commitments):
        """ A look at the shared component list before signing anything. Nothing here.
        (TODO: check the components list and see if there are enough inputs/outputs
        for there to be significant privacy.) """

    def check_components_for_blame(self, all_components, mycomponents, all_commitments):
        """ A sanity check on the shared component list when skip_signatures is True, before sending MyProofsList. """

    def find_duplicate_outpoints(self, all_components):
        """ Return set of duplicated (prev_txid, prev_index) outpoints in all_components to report during blame. """
        return set()

    def tx_from_components(self, all_components, session_hash):
        return tx_from_components(all_components, session_hash)

    def tx_sighash(self, tx, i):
        return sha256(sha256(bytes.fromhex(tx.serialize_preimage(i, 0x41, use_cache = True))))

    def tx_sighash_type(self):
        return 0x41

    def validate_proof(self, proofblob, commitment, all_components, bad_components):
        return validate_proof_internal(proofblob, commitment, all_components, bad_components, self.component_feerate)

    def check_input(self, inpcomp, timeout=5):
        check_input_electrumx(self.network, inpcomp, timeout=timeout)

    # ---

    def run_round(self, covert):
        self.status = ('running', 'Starting round {}'.format(self.roundcount))
        msg = self.recv('startround', timeout = 2 * Protocol.WARMUP_SLOP + Protocol.STANDARD_TIMEOUT)
        # record the time we got this message; it forms the basis time for all
        # covert activities.
        clock = time.monotonic
        covert_T0 = clock()
        covert_clock = lambda: clock() - covert_T0

        round_time = msg.server_time

        # Check the server's declared unix time, which will be committed.
        clock_mismatch = msg.server_time - time.time()
        if abs(clock_mismatch) > Protocol.MAX_CLOCK_DISCREPANCY:
            raise FusionError(f"Clock mismatch too large: {clock_mismatch:+.3f}.")

        if self.t_fusionbegin is not None:
            # On the first startround message, check that the warmup time
            # was within acceptable bounds.
            lag = covert_T0 - self.t_fusionbegin - Protocol.WARMUP_TIME
            if abs(lag) > Protocol.WARMUP_SLOP:
                raise FusionError(f"Warmup period too different from expectation (|{lag:.3f}s| > {Protocol.WARMUP_SLOP:.3f}s).")
            self.t_fusionbegin = None

        self.print_error(f"round starting at {time.time()}")

        sum_in, total_fee, excess_fee = self.funds_recheck()

        round_pubkey = msg.round_pubkey

        blind_nonce_points = msg.blind_nonce_points
        if len(blind_nonce_points) != self.num_components:
            raise FusionError('blind nonce miscount')

        num_blanks = self.num_components - len(self.inputs) - len(self.outputs)
        (mycommitments, mycomponentslots, mycomponents, myproofs, privkeys), pedersen_amount, pedersen_nonce = self.gen_components(num_blanks)

        assert excess_fee == pedersen_amount # sanity check that we didn't mess up the above
        assert len(set(mycomponents)) == len(mycomponents) # no duplicates

        blindsigrequests = [schnorr.BlindSignatureRequest(round_pubkey, R, sha256(m))
                            for R,m in zip(blind_nonce_points, mycomponents)]

        random_number = secrets.token_bytes(32)

        # our final chance to leave in the nicest way possible: before sending commitments / requesting signatures.
        covert.check_ok()
        self.check_stop()
        self.check_coins()

        self.send(pb.PlayerCommit(initial_commitments = mycommitments,
                                  excess_fee = excess_fee,
                                  pedersen_total_nonce = pedersen_nonce,
                                  random_number_commitment = sha256(random_number),
                                  blind_sig_requests = [r.get_request() for r in blindsigrequests],
                                  ))

        msg = self.recv('blindsigresponses', timeout=Protocol.T_START_COMPS)
        if len(msg.scalars) != len(blindsigrequests):
            raise FusionError('blind sig response miscount')
        try:
            blindsigs = [r.finalize(sbytes, check=True)
                         for r, sbytes in zip(blindsigrequests, msg.scalars)]
        except (ValueError, RuntimeError, AssertionError) as e:
            raise FusionError(f'bad blind signature from server: {e}') from e

        # sleep until the covert component phase really starts, to catch covert connection failures.
        remtime = Protocol.T_START_COMPS - covert_clock()
        if remtime < 0:
            raise FusionError('Arrived at covert-component phase too slowly.')
        time.sleep(remtime)

        # Our final check to leave the fusion pool, before we start telling our
        # components. This is much more annoying since it will cause the round
        # to fail, but since we would end up killing the round anyway then it's
        # best for our privacy if we just leave now.
        # (This also is our first call to check_connected.)
        covert.check_connected()
        self.check_coins()
        max_comp_lag = min(1.0, 0.25 * Protocol.COVERT_SUBMIT_WINDOW)
        if covert_clock() - Protocol.T_START_COMPS > max_comp_lag:
            raise FusionError('Component preparation missed covert submission window.')

        ### Start covert component submissions
        self.print_error("starting covert component submission")
        self.status = ('running', 'covert submission: components')

        # If we fail after this point, we want to stop connections gradually and
        # randomly. We don't want to stop them
        # all at once, since if we had already provided our input components
        # then it would be a leak to have them all drop at once.
        covert.set_stop_time(covert_T0 + Protocol.T_START_CLOSE)

        comp_gate_cond = self._ensure_comp_gate_cond()
        comp_inflight_conns = self._comp_inflight_conns

        def _authorize_component_send(scheduled_time=None):
            with comp_gate_cond:
                self.check_stop(running=True)
                if not getattr(self, '_comp_gate_open', False):
                    raise FusionError('session ended before component submission')
                if covert.stopping:
                    raise FusionError('covert submitter stopped')
                now = time.monotonic()
                if scheduled_time is not None and now - scheduled_time > max_comp_lag:
                    raise FusionError('component submission window missed')
                if now - covert_T0 > Protocol.TS_EXPECTING_COVERT_COMPONENTS:
                    raise FusionError('component submission window missed')

            def _dispatch_component(do_send, connection=None):
                tlock = self._ensure_transport_lock()
                with comp_gate_cond:
                    with tlock:
                        self.check_stop(running=True)
                        if not getattr(self, '_comp_gate_open', False):
                            raise FusionError('session ended before component submission')
                        if covert.stopping:
                            raise FusionError('covert submitter stopped')
                        now_d = time.monotonic()
                        if scheduled_time is not None and now_d - scheduled_time > max_comp_lag:
                            raise FusionError('component submission window missed')
                        if now_d - covert_T0 > Protocol.TS_EXPECTING_COVERT_COMPONENTS:
                            raise FusionError('component submission window missed')
                        self._comp_inflight = getattr(self, '_comp_inflight', 0) + 1
                        if connection is not None:
                            comp_inflight_conns[id(connection)] = connection
                try:
                    self.check_stop(running=True)
                    if not getattr(self, '_comp_gate_open', False):
                        raise FusionError('session ended before component submission')
                    if covert.stopping:
                        raise FusionError('covert submitter stopped')
                    now_d = time.monotonic()
                    if scheduled_time is not None and now_d - scheduled_time > max_comp_lag:
                        raise FusionError('component submission window missed')
                    if now_d - covert_T0 > Protocol.TS_EXPECTING_COVERT_COMPONENTS:
                        raise FusionError('component submission window missed')
                    do_send()
                finally:
                    with comp_gate_cond:
                        with tlock:
                            self._comp_inflight = max(0, getattr(self, '_comp_inflight', 1) - 1)
                            if connection is not None:
                                comp_inflight_conns.pop(id(connection), None)
                        if self._comp_inflight == 0:
                            comp_gate_cond.notify_all()

            return _dispatch_component

        # Schedule covert submissions.
        messages = [None] * len(mycomponents)
        for i, (comp, sig) in enumerate(zip(mycomponents, blindsigs)):
            messages[mycomponentslots[i]] = pb.CovertComponent(round_pubkey = round_pubkey, signature = sig, component = comp)
        assert all(messages)
        with comp_gate_cond:
            with self._ensure_transport_lock():
                self.check_stop(running=True)
                self._comp_gate_open = True
        try:
            covert.schedule_submissions(covert_T0 + Protocol.T_START_COMPS, messages,
                                        pre_submit=_authorize_component_send)

            # While submitting, we download the (large) full commitment list.
            msg = self.recv('allcommitments', timeout=Protocol.T_START_SIGS)
            all_commitments = tuple(msg.initial_commitments)

            # Quick check on the commitment list.
            if len(set(all_commitments)) != len(all_commitments):
                raise FusionError('Commitments list includes duplicates.')
            try:
                my_commitment_idxes = [all_commitments.index(c) for c in mycommitments]
            except ValueError:
                raise FusionError('One or more of my commitments missing.')
            self.check_commitments(all_commitments, mycommitments)

            remtime = Protocol.T_START_SIGS - covert_clock()
            if remtime < 0:
                raise FusionError('took too long to download commitments list')

            # Once all components are received, the server shares them with us:
            msg = self.recv('sharecovertcomponents', timeout=Protocol.T_START_SIGS)
            all_components = tuple(msg.components)
            skip_signatures = bool(msg.skip_signatures)

            # Critical check on server's response timing.
            if covert_clock() > Protocol.T_START_SIGS:
                raise FusionError('Shared components message arrived too slowly.')

            covert.check_done()
        finally:
            self._close_comp_gate()

        # Find my components
        try:
            mycomponent_idxes = [all_components.index(c) for c in mycomponents]
        except ValueError:
            raise FusionError('One or more of my components missing.')


        if not skip_signatures:
            self.check_components(all_components, mycomponents, all_commitments)
        else:
            self.check_components_for_blame(all_components, mycomponents, all_commitments)


        # The session hash includes all relevant information that the server
        # should have told equally to all the players. If the server tries to
        # sneakily spy on players by saying different things to them, then the
        # users will sign different transactions and the fusion will fail.
        self.last_hash = session_hash = calc_round_hash(self.last_hash, round_pubkey, round_time, all_commitments, all_components)
        if msg.HasField('session_hash') and msg.session_hash != session_hash:
            raise FusionError('Session hash mismatch (bug!)')

        ### Start covert signature submissions (or skip)

        if not skip_signatures:
            self.print_error("starting covert signature submission")
            self.status = ('running', 'covert submission: signatures')

            if len(set(all_components)) != len(all_components):
                raise FusionError('Server component list includes duplicates.')

            tx, input_indices = self.tx_from_components(all_components, session_hash)

            # iterate over my inputs and sign them
            # We don't use tx.sign() here since:
            # - it doesn't currently allow us to use sighash cache.
            # - it's a bit dangerous to sign all inputs since this invites
            #   attackers to try to get us to sign coins we own but that we
            #   didn't submit. (with other bugs, could lead to funds loss!).
            # - we'd need to extract out the result anyway, so doesn't win
            #   anything in simplicity.
            messages = [None] * len(mycomponents)
            for i, (cidx, inp) in enumerate(zip(input_indices, tx.inputs())):
                try:
                    mycompidx = mycomponent_idxes.index(cidx)
                except ValueError:
                    continue # not my input
                sec, compressed = self.keypairs[inp['pubkeys'][0]]
                sighash = self.tx_sighash(tx, i)
                sig = schnorr.sign(sec, sighash)

                messages[mycomponentslots[mycompidx]] = pb.CovertTransactionSignature(txsignature = sig, which_input = i)
            # Revalidate wallet inputs immediately before scheduling signature submission, and
            # again right before each signature leaves on the wire so late BCMR discoveries,
            # reorgs, user freezes, hard stops, cleanup, or timing stalls cannot leak signatures.
            self.check_stop(running=True)
            self.check_coins()
            if covert_clock() > Protocol.T_START_SIGS:
                raise FusionError('Signature preparation missed covert submission window.')
            max_sig_lag = min(1.0, 0.25 * Protocol.COVERT_SUBMIT_WINDOW)
            sig_gate_cond = self._ensure_sig_gate_cond()
            inflight_conns = self._sig_inflight_conns

            def _authorize_signature_send(scheduled_time=None):
                now = time.monotonic()
                if scheduled_time is not None and now - scheduled_time > max_sig_lag:
                    raise FusionError('signature submission window missed')
                if now - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                    raise FusionError('signature submission window missed')
                with sig_gate_cond:
                    self.check_stop(running=True)
                    if not getattr(self, '_sig_gate_open', False):
                        raise FusionError('session ended before signature submission')
                    if covert.stopping:
                        raise FusionError('covert submitter stopped')
                    now = time.monotonic()
                    if scheduled_time is not None and now - scheduled_time > max_sig_lag:
                        raise FusionError('signature submission window missed')
                    if now - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                        raise FusionError('signature submission window missed')
                    self.check_coins()
                    self.check_stop(running=True)
                    if not getattr(self, '_sig_gate_open', False):
                        raise FusionError('session ended before signature submission')
                    if covert.stopping:
                        raise FusionError('covert submitter stopped')
                    now = time.monotonic()
                    if scheduled_time is not None and now - scheduled_time > max_sig_lag:
                        raise FusionError('signature submission window missed')
                    if now - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                        raise FusionError('signature submission window missed')

                def _dispatch_signature(do_send, connection=None):
                    tlock = self._ensure_transport_lock()
                    wallets = sorted(
                        (w for w in getattr(self, 'source_wallet_info', ()) if getattr(w, 'lock', None) is not None),
                        key=id,
                    )
                    admitted = False
                    write_attempted = False
                    try:
                        with ExitStack() as wstack:
                            with sig_gate_cond:
                                self.check_stop(running=True)
                                if not getattr(self, '_sig_gate_open', False):
                                    raise FusionError('session ended before signature submission')
                                if covert.stopping:
                                    raise FusionError('covert submitter stopped')
                                now_d = time.monotonic()
                                if scheduled_time is not None and now_d - scheduled_time > max_sig_lag:
                                    raise FusionError('signature submission window missed')
                                if now_d - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                                    raise FusionError('signature submission window missed')
                                # Hold all source wallet locks atomically from final eligibility validation
                                # through transport admission and the bounded send write (releasing before
                                # recv_pb ack wait) while maintaining strict lock order:
                                # sig_gate_cond < wallet.lock < _transport_lock < _stop_lock.
                                for w in wallets:
                                    wstack.enter_context(w.lock)
                                self.check_coins()
                                with tlock:
                                    self.check_stop(running=True)
                                    if not getattr(self, '_sig_gate_open', False):
                                        raise FusionError('session ended before signature submission')
                                    if covert.stopping:
                                        raise FusionError('covert submitter stopped')
                                    now_d = time.monotonic()
                                    if scheduled_time is not None and now_d - scheduled_time > max_sig_lag:
                                        raise FusionError('signature submission window missed')
                                    if now_d - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                                        raise FusionError('signature submission window missed')
                                    self._sig_inflight = getattr(self, '_sig_inflight', 0) + 1
                                    if connection is not None:
                                        inflight_conns[id(connection)] = connection
                                    admitted = True
                            # sig_gate_cond and _transport_lock are released; source wallet locks stay
                            # held through the bounded write so wallet state cannot change before send.
                            self.check_stop(running=True)
                            if not getattr(self, '_sig_gate_open', False):
                                raise FusionError('session ended before signature submission')
                            if covert.stopping:
                                raise FusionError('covert submitter stopped')
                            now_d = time.monotonic()
                            if scheduled_time is not None and now_d - scheduled_time > max_sig_lag:
                                raise FusionError('signature submission window missed')
                            if now_d - covert_T0 > Protocol.TS_EXPECTING_COVERT_SIGNATURES:
                                raise FusionError('signature submission window missed')
                            write_attempted = True
                            self._signatures_sent = True
                            do_send()
                    finally:
                        if admitted:
                            with sig_gate_cond:
                                with tlock:
                                    if write_attempted:
                                        self._signatures_sent = True
                                    self._sig_inflight = max(0, getattr(self, '_sig_inflight', 1) - 1)
                                    if connection is not None:
                                        inflight_conns.pop(id(connection), None)
                                if self._sig_inflight == 0:
                                    sig_gate_cond.notify_all()

                return _dispatch_signature

            with sig_gate_cond:
                with self._ensure_transport_lock():
                    self.check_stop(running=True)
                    self._sig_gate_open = True
            try:
                covert.schedule_submissions(covert_T0 + Protocol.T_START_SIGS, messages,
                                            pre_submit=_authorize_signature_send)
                self._signed_txid = None

                # wait for result
                msg = self.recv('fusionresult', timeout=Protocol.T_EXPECTING_CONCLUSION - Protocol.TS_EXPECTING_COVERT_COMPONENTS)

                # Critical check on server's response timing.
                if covert_clock() > Protocol.T_EXPECTING_CONCLUSION:
                    raise FusionError('Fusion result message arrived too slowly.')

                covert.check_done()
            finally:
                self._close_sig_gate()

            if msg.ok:
                allsigs = msg.txsignatures
                # assemble the transaction.
                if len(allsigs) != len(tx.inputs()):
                    raise FusionError('Server gave wrong number of signatures.')
                sighash_hex = f'{self.tx_sighash_type():02x}'
                for i, (sig, inp) in enumerate(zip(allsigs, tx.inputs())):
                    if len(sig) != 64:
                        raise FusionError('server relayed bad signature')
                    inp['signatures'] = [sig.hex() + sighash_hex]

                assert tx.is_complete()
                txhex = tx.serialize()

                self._signed_txid = self.txid = txid = tx.txid()
                sum_in_str = format_satoshis(sum_in, num_zeros=8)
                fee_str = str(total_fee)
                feeloc = _('fee')
                label_body = f"{len(self.inputs)}⇢{len(self.outputs)}, {sum_in_str} BCH (−{fee_str} sats {feeloc})"
                wallets = set(self.source_wallet_info.keys())
                wallets.add(self.target_wallet)
                if len(wallets) > 1:
                    label_body += f" {sorted(str(w) for w in self.source_wallet_info.keys())!r} ➡ {str(self.target_wallet)!r}"
                # If we have any sweep-inputs, should also modify label
                # If we have any send-outputs, should also modify label
                def update_wallet_label_in_main_thread_paranoia(wallets, txid, label_body):
                    '''We do it this way because run_hook may be invoked as a
                    result of set_label and that's not well defined if not done
                    in the main (GUI) thread. '''
                    base_label = f"{self.tx_label_prefix()} {label_body}"
                    for w in wallets:
                        with w.lock:
                            existing_label = w.labels.get(txid, None)
                            label = (existing_label + '; ' + base_label) if existing_label is not None else base_label
                            w.set_label(txid, label)

                do_in_main_thread(update_wallet_label_in_main_thread_paranoia,
                                  wallets, txid, label_body)

                try:
                    # deep copy here is extra (possibly unnecessary) paranoia to
                    # freeze the tx that is broadcast and not allow it to point
                    # to our all_components data, etc.
                    self.network.broadcast_transaction2(copy.deepcopy(tx),)
                except ServerError as e:
                    nice_msg, = e.args
                    server_msg = str(e.server_msg)
                    if isinstance(e, TxHashMismatch):
                        # This should never actually happen. The TxHashMismatch
                        # bug is believed to have been fixed as of
                        # commit 4582391276a377c7a91a7a4285f4336abce2014b.
                        self.print_error("Server responded with:", server_msg, ", we expected:", txid)
                    acceptable_substrings = (
                        r"txn-already-in-mempool", r"txn-already-known",
                        r"transaction already in block chain",
                    )
                    if not any(s in server_msg for s in acceptable_substrings):
                        server_msg = server_msg.replace(txhex, "<...tx hex...>")
                        self.print_error("tx broadcast failed:", repr(server_msg))
                        raise FusionError(f"could not broadcast the transaction: {nice_msg}") from e
                except TimeoutException:
                    raise FusionError("could not broadcast the transaction due to timeout")

                self.print_error(f"successful broadcast of {txid}")
                return True

            else:
                # Keep _signatures_sent=True across negative results/restarts: once signatures
                # were distributed, exposed output addresses must not be unreserved on failure.
                bad_components = set(msg.bad_components)
                if not bad_components.isdisjoint(mycomponent_idxes):
                    self.print_error(f"bad components: {sorted(bad_components)} mine: {sorted(mycomponent_idxes)}")
                    raise FusionError("server thinks one of my components is bad!")
        else: # skip_signatures True
            bad_components = set()


        ### Blame phase ###

        covert.set_stop_time(covert_T0 + Protocol.T_START_CLOSE_BLAME)
        self.print_error("sending proofs")
        self.status = ('running', 'round failed - sending proofs')

        # create a list of commitment indexes, but leaving out mine.
        others_commitment_idxes = [i for i in range(len(all_commitments)) if i not in my_commitment_idxes]
        N = len(others_commitment_idxes)
        assert N == len(all_commitments) - len(mycommitments)
        if N == 0:
            raise FusionError("Fusion failed with only me as player -- I can only blame myself.")

        # where should I send my proofs?
        dst_commits = [all_commitments[others_commitment_idxes[rand_position(random_number, N, i)]] for i in range(len(mycommitments))]
        # generate the encrypted proofs
        encproofs = [b'']*len(mycommitments)
        for i, (dst_commit, proof) in enumerate(zip(dst_commits, myproofs)):
            msg = pb.InitialCommitment()
            try:
                msg.ParseFromString(dst_commit)
            except DecodeError:
                raise FusionError("Server relayed a bad commitment; can't proceed with blame.")
            proof.component_idx = mycomponent_idxes[i]
            try:
                encproofs[i] = encrypt.encrypt(proof.SerializeToString(), msg.communication_key, pad_to_length = 80)
            except encrypt.EncryptionFailed:
                # The communication key was bad (probably invalid x coordinate).
                # We will just send a blank. They can't even blame us since there is no private key! :)
                continue

        self.send(pb.MyProofsList(encrypted_proofs = encproofs,
                                  random_number = random_number,
                                  ))

        self.status = ('running', 'round failed - checking proofs')

        self.print_error("receiving proofs")
        msg = self.recv('theirproofslist', timeout = 2 * Protocol.STANDARD_TIMEOUT)
        max_relayed = len(all_commitments) - len(mycommitments)
        if len(msg.proofs) > max_relayed:
            raise FusionError("Server relayed too many proofs")
        my_commit_set = set(my_commitment_idxes)
        seen_src_commits = set()
        blames = []
        pending_blockchain_checks = []
        count_inputs = 0
        duplicate_outpoints = self.find_duplicate_outpoints(all_components)
        blame_deadline = time.monotonic() + Protocol.BLAME_VERIFY_TIME
        # Pass 1 (local crypto only): decrypt and validate all proofs first and immediately emit
        # duplicate-outpoint attributions so transient ElectrumX failures or slow lookups never
        # discard or delay cryptographically verified duplicate evidence.
        for i, rp in enumerate(msg.proofs):
            if time.monotonic() >= blame_deadline:
                self.print_error("blame verification deadline reached; skipping remaining relayed proofs")
                break
            if rp.src_commitment_idx in my_commit_set or rp.src_commitment_idx in seen_src_commits:
                raise FusionError("Server relayed invalid or duplicate proof source index")
            seen_src_commits.add(rp.src_commitment_idx)
            if len(rp.encrypted_proof) > 200:
                raise FusionError("Server relayed oversized encrypted proof")
            try:
                privkey = privkeys[rp.dst_key_idx]
                commitmentblob = all_commitments[rp.src_commitment_idx]
            except IndexError:
                raise FusionError("Server relayed bad proof indices")
            try:
                proofblob, skey = encrypt.decrypt(rp.encrypted_proof, privkey)
            except encrypt.DecryptionFailed:
                self.print_error("found an undecryptable proof")
                blames.append(pb.Blames.BlameProof(which_proof = i, privkey = privkey, blame_reason = 'undecryptable'))
                continue
            try:
                commitment = pb.InitialCommitment()
                commitment.ParseFromString(commitmentblob)
            except DecodeError:
                raise FusionError("Server relayed bad commitment")
            try:
                inpcomp = self.validate_proof(proofblob, commitment, all_components, bad_components)
            except ValidationError as e:
                self.print_error(f"found an erroneous proof: {e.args[0]}")
                blames.append(pb.Blames.BlameProof(which_proof = i, session_key = skey, blame_reason = e.args[0]))
                continue

            if inpcomp is not None:
                count_inputs += 1
                if (inpcomp.prev_txid, inpcomp.prev_index) in duplicate_outpoints:
                    self.print_error(f"found a duplicate input [{rp.src_commitment_idx}]: ({inpcomp.prev_txid[::-1].hex()}:{inpcomp.prev_index})")
                    blames.append(pb.Blames.BlameProof(which_proof = i, session_key = skey,
                                                       blame_reason = 'duplicate input outpoint',
                                                       need_lookup_blockchain = True))
                else:
                    pending_blockchain_checks.append((i, rp, skey, inpcomp))

        # Pass 2: perform ElectrumX blockchain verification on remaining non-duplicate inputs.
        for i, rp, skey, inpcomp in pending_blockchain_checks:
            rem = blame_deadline - time.monotonic()
            if rem <= 0:
                self.print_error("blame verification deadline reached; skipping remaining blockchain lookups")
                break
            try:
                self.check_input(inpcomp, timeout=min(5.0, rem))
            except ValidationError as e:
                if blame_deadline - time.monotonic() <= 0:
                    self.print_error("blame verification deadline reached after lookup; ignoring late blame")
                    break
                self.print_error(f"found a bad input [{rp.src_commitment_idx}]: {e.args[0]} ({inpcomp.prev_txid[::-1].hex()}:{inpcomp.prev_index})")
                blames.append(pb.Blames.BlameProof(which_proof = i, session_key = skey, blame_reason = 'input does not match blockchain: ' + e.args[0],
                                                   need_lookup_blockchain = True))
            except Exception as e:
                self.print_error(f"verified an input internally, but was unable to check it against blockchain: {repr(e)}")
        self.print_error(f"checked {len(msg.proofs)} proofs, {count_inputs} of them inputs")

        self.print_error("sending blames")
        self.send(pb.Blames(blames = blames))

        self.status = ('running', 'awaiting restart')

        # Await the final 'restartround' message. It might take some time
        # to arrive since other players might be slow, and then the server
        # itself needs to check blockchain.
        self.recv('restartround', timeout = 2 * (Protocol.STANDARD_TIMEOUT + Protocol.BLAME_VERIFY_TIME))
