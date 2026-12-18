#!/usr/bin/env python3
#
# Electron Cash - a lightweight Bitcoin Cash client
# CashFusion - an advanced coin anonymizer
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
"""Wallet integration and lifecycle manager (`TokenFusing`) for CashTokenFusion."""

from collections import namedtuple
from contextlib import nullcontext
from dataclasses import dataclass, field
import json
import math
import random
import secrets
import ssl
import threading
import time
import weakref

from electroncash import Transaction, networks, token
from electroncash.address import Address
from electroncash.bitcoin import TYPE_ADDRESS, TYPE_SCRIPT
from electroncash.i18n import _
from electroncash.util import InvalidPassword, PrintError, format_satoshis_plain
from electroncash.wallet import calc_dust

from . import fusion_token_pb2 as token_pb
from . import token_client
from . import token_protocol as tt
from .comms import get_current_genesis_hash
from .covert import is_tor_port, limiter
from .fusion import MAX_COMPONENTS, MIN_TX_COMPONENTS, can_fuse_from, can_fuse_to
from .token_client import MIN_PLAIN_OUTPUTS, TokenFusion, eligible_quanta
from .util import FusionError, size_of_output

BCH_FOR_ONE_COIN = 150000
BCH_LESS_PER_COIN = 20000
BCH_AT_LEAST = 80000
BCH_MAX = 400000
MAX_BCH_COINS = 7
MAX_TOKEN_CONFIG_BYTES = 1024 * 1024  # 1 MiB cap on local server tokens.json config files
AUTO_INTERVAL = 300.0
AUTO_COIN_CHANGE_FLOOR = 10.0
TOKEN_INACTIVE_TIMEOUT = 1800
NOTHING_FITS_INTERVAL = 6 * 3600.0
SERVER_TIERS_TTL = 300.0
SERVER_TIERS_ERROR_TTL = 30.0
PREPARE_BCH_TARGET = 300000             # 0.003 BCH: fits [150k, 400k] and hits 10k/33k/100k tiers
PREPARE_BCH_OPTIMIZE_THRESHOLD = 1000000  # 0.01 BCH: offer optional uniformization above this
TOKEN_TIER_DEFAULTS = dict(max_units=20, output_value=1000, min_token_inputs=6, min_fused_outputs=12,
                           min_input_value=650, max_input_value=1500)

MAINNET_SERVER = ('tokenfusion.pat.mn', 8789, True)
CHIPNET_SERVER = ('chipnet-tokenfusion.pat.mn', 8790, True)
LOCAL_SERVER = ('localhost', 8788, False)

SERVER_KEY = 'cashfusion_token_server'
AUTOFUSE_KEY = 'cashfusion_token_autofuse'
CATEGORIES_KEY = 'cashfusion_token_categories'
FUSE_DEPTH_KEY = 'cashfusion_token_fuse_depth'
AUTO_PREPARE_KEY = 'cashfusion_token_auto_prepare'
DEFAULT_FUSE_DEPTH = 1
MAX_FUSE_DEPTH = 10
_UNSET = object()


# --- config & wallet settings

is_local_host = tt.is_local_host


def default_server():
    if networks.net is networks.MainNet:
        return MAINNET_SERVER
    if networks.net is networks.ChipNet:
        return CHIPNET_SERVER
    return LOCAL_SERVER


def server_list():
    """Preset servers for the active network: default first, followed by localhost."""
    default = default_server()
    return [default] if default == LOCAL_SERVER else [default, LOCAL_SERVER]


def get_server(config):
    server = config.get(SERVER_KEY, _UNSET)
    if server is _UNSET:
        return default_server()
    if (not isinstance(server, (list, tuple)) or len(server) != 3 or not isinstance(server[0], str) or not server[0]
            or not isinstance(server[1], int) or isinstance(server[1], bool) or not 0 < server[1] < 65536):
        return None
    return server[0], server[1], bool(server[2])


def set_server(config, host, port, ssl=False):
    if host:
        config.set_key(SERVER_KEY, (host, int(port), bool(ssl)))
    else:
        # Store an explicit empty entry so clearing the server stays disabled instead of reverting to default_server().
        config.set_key(SERVER_KEY, ('', 0, False))


def reset_server(config):
    config.set_key(SERVER_KEY, None)


def category_hex(category):
    return bytes(category)[::-1].hex()


def category_bytes(hex_id):
    category = bytes.fromhex(hex_id)[::-1]
    if len(category) != 32:
        raise ValueError('a category is 32 bytes')
    return category


def get_autofuse(wallet):
    return bool(wallet.storage.get(AUTOFUSE_KEY, False))


def get_categories(wallet):
    stored = wallet.storage.get(CATEGORIES_KEY, ())
    if not isinstance(stored, (list, tuple)):
        return []
    good = []
    for hex_id in stored:
        try:
            cat = category_bytes(hex_id)
            if not tt.is_wildcard_category(cat):
                good.append(category_hex(cat))
        except (TypeError, ValueError):
            pass
    return good


def set_categories(wallet, hex_ids):
    cleaned = set()
    for hex_id in hex_ids:
        cat = category_bytes(hex_id)
        if tt.is_wildcard_category(cat):
            raise ValueError('wildcard category cannot be selected')
        cleaned.add(category_hex(cat))
    wallet.storage.put(CATEGORIES_KEY, sorted(cleaned))


def get_fuse_depth(wallet):
    raw = wallet.storage.get(FUSE_DEPTH_KEY, DEFAULT_FUSE_DEPTH)
    if isinstance(raw, bool) or not isinstance(raw, int):
        return DEFAULT_FUSE_DEPTH
    return max(1, min(MAX_FUSE_DEPTH, raw))


def set_fuse_depth(wallet, depth):
    if isinstance(depth, bool) or not isinstance(depth, int):
        raise ValueError('fuse depth must be an integer')
    lock = getattr(wallet, 'lock', None)
    with (lock if lock is not None else nullcontext()):
        wallet.storage.put(FUSE_DEPTH_KEY, max(1, min(MAX_FUSE_DEPTH, depth)))


def get_auto_prepare(wallet):
    return bool(wallet.storage.get(AUTO_PREPARE_KEY, False))


def set_auto_prepare(wallet, enabled):
    lock = getattr(wallet, 'lock', None)
    with (lock if lock is not None else nullcontext()):
        wallet.storage.put(AUTO_PREPARE_KEY, bool(enabled))


def format_bch(sats):
    return f"{format_satoshis_plain(sats)} BCH"


# --- coins & selection

def is_fungible_only(coin, category=None):
    token_data = coin.get('token_data')
    return (token_data is not None and token_data.bitfield == token.Structure.HasAmount
            and (category is None or token_data.id == category) and not coin.get('slp_token'))


def token_fusion_quantum(tx, wallet=None):
    """Return the quantum of a structurally valid single-category fungible token fusion tx, or None."""
    inputs = tx.inputs()
    outputs = tx.outputs()
    if not outputs:
        return None
    # Protocol allows at most MAX_PLAYERS players and MAX_NUM_COMPONENTS components per player,
    # and requires at least max(MIN_PLAYERS, MIN_TOKEN_TIER_FLOOR_TOKEN_INPUTS, num_players)
    # token inputs (so total inputs must also be >= inferred min_players).
    visible_components = len(inputs) + len(outputs) - 1
    min_players = max(
        tt.MIN_PLAYERS,
        tt.MIN_TOKEN_TIER_FLOOR_TOKEN_INPUTS,
        (visible_components + tt.MAX_NUM_COMPONENTS - 1) // tt.MAX_NUM_COMPONENTS,
    )
    if min_players > tt.MAX_PLAYERS or len(inputs) < min_players:
        return None
    version = getattr(tx, 'version', None)
    if version is not None and version != 1:
        return None
    locktime = getattr(tx, 'locktime', None)
    if locktime is not None and locktime != 0:
        return None
    if any(inp.get('sequence', 0xffffffff) != 0xffffffff for inp in inputs):
        return None
    raw = getattr(tx, 'raw', None)
    if isinstance(raw, str):
        if len(raw) // 2 > tt.MAX_STANDARD_TX_SIZE:
            return None
    elif raw is None and hasattr(tx, 'estimated_size'):
        try:
            if tx.estimated_size() > tt.MAX_STANDARD_TX_SIZE:
                return None
        except Exception:
            pass
    otype0, destination, value = outputs[0]
    if otype0 != TYPE_SCRIPT or value != 0:
        return None
    parsed = tt.parse_fusion_op_return(getattr(destination, 'script', b''))
    if not parsed or parsed[1] is None:
        return None
    quantum = parsed[1]
    if not 1 <= quantum <= tt.MAX_TOKEN_AMOUNT:
        return None
    token_datas = tx.token_datas()
    if len(token_datas) != len(outputs) or token_datas[0] is not None:
        return None
    min_tok_sats = tt.min_token_tier_output_value()
    seen_cat = None
    tok_sats = None
    fused_count = 0
    min_out_fee = 0
    total_tok = 0
    total_out_sats = 0
    for (otype, dest, out_val), td in zip(outputs[1:], token_datas[1:]):
        if otype != TYPE_ADDRESS or not isinstance(dest, Address):
            return None
        if not 0 <= out_val <= tt.MAX_MONEY:
            return None
        total_out_sats += out_val
        if total_out_sats > tt.MAX_MONEY:
            return None
        script = dest.to_script()
        if td is None:
            if out_val < tt.dust_limit(len(script)):
                return None
            min_out_fee += size_of_output(script)
            continue
        if td.bitfield != token.Structure.HasAmount or not 1 <= td.amount <= tt.MAX_TOKEN_AMOUNT:
            return None
        if td.id == tt.WILDCARD_CATEGORY:
            return None
        if not min_tok_sats <= out_val <= tt.MAX_TOKEN_TIER_OUTPUT_VALUE:
            return None
        if tok_sats is None:
            tok_sats = out_val
        elif out_val != tok_sats:
            return None
        if seen_cat is None:
            seen_cat = td.id
        elif td.id != seen_cat:
            return None
        if td.amount >= quantum:
            if td.amount % quantum != 0 or td.amount // quantum > 0xFFFFFFFF:
                return None
            fused_count += 1
        min_out_fee += size_of_output(token.wrap_spk(td, script))
        total_tok += td.amount
        if total_tok > tt.MAX_TOKEN_AMOUNT:
            return None
    if seen_cat is None or fused_count < tt.MIN_TOKEN_TIER_FLOOR_FUSED_OUTPUTS:
        return None
    # Every component pays >= 1 sat/byte (MIN_COMPONENT_FEERATE = 1,000 sat/kB):
    # every fusion input is P2PKH (>= 141 B, 173 B when uncompressed 65-byte pubkey is known);
    # output fees use exact serialized locking scripts (including P2SH20 and CashToken prefixes).
    min_in_fee = 0
    for inp in inputs:
        itype = inp.get('type')
        if itype not in (None, 'p2pkh', 'unknown'):
            return None
        iaddr = inp.get('address')
        if isinstance(iaddr, Address) and iaddr.kind != Address.ADDR_P2PKH:
            return None
        pks = inp.get('pubkeys')
        if isinstance(pks, (list, tuple)) and len(pks) > 1:
            return None
        pk0 = pks[0] if isinstance(pks, (list, tuple)) and pks else None
        min_in_fee += 173 if (isinstance(pk0, str) and len(pk0) == 130) else 141
    min_comp_fee = min_in_fee + min_out_fee
    known_tok_in = 0
    known_tok_sats = 0
    known_bch_sats = 0
    known_tok_amt = 0
    unk_in = 0
    wallet_txs = getattr(wallet, 'transactions', None) if wallet is not None else None
    if isinstance(wallet_txs, dict):
        for inp in inputs:
            prev_h = inp.get('prevout_hash')
            prev_n = inp.get('prevout_n')
            prev_tx = wallet_txs.get(prev_h) if isinstance(prev_h, str) and isinstance(prev_n, int) else None
            if prev_tx is None:
                unk_in += 1
                continue
            prev_dec = (Transaction(prev_tx.raw)
                        if isinstance(prev_tx, Transaction) and prev_tx.is_memory_compact()
                        else prev_tx)
            prev_outs = prev_dec.outputs()
            prev_tds = prev_dec.token_datas()
            if not (0 <= prev_n < len(prev_outs)) or len(prev_tds) != len(prev_outs):
                return None
            prev_otype, prev_dest, prev_val = prev_outs[prev_n]
            if prev_otype != TYPE_ADDRESS or not isinstance(prev_dest, Address) or prev_dest.kind != Address.ADDR_P2PKH:
                return None
            iaddr = inp.get('address')
            if isinstance(iaddr, Address) and iaddr != prev_dest:
                return None
            pks = inp.get('pubkeys')
            pk0 = pks[0] if isinstance(pks, (list, tuple)) and pks else None
            if isinstance(pk0, str) and len(pk0) in (66, 130):
                try:
                    pk_bytes = bytes.fromhex(pk0)
                except ValueError:
                    return None
                if Address.from_pubkey(pk_bytes) != prev_dest:
                    return None
            prev_td = prev_tds[prev_n]
            if prev_td is None:
                known_bch_sats += prev_val
            else:
                if (prev_td.bitfield != token.Structure.HasAmount
                        or prev_td.id != seen_cat
                        or not quantum <= prev_td.amount <= tt.MAX_TOKEN_AMOUNT
                        or not tt.MIN_TOKEN_TIER_INPUT_VALUE <= prev_val <= tt.MAX_TOKEN_TIER_OUTPUT_VALUE):
                    return None
                known_tok_in += 1
                known_tok_sats += prev_val
                known_tok_amt += prev_td.amount
                if known_tok_amt > total_tok:
                    return None
    else:
        unk_in = len(inputs)
    rem_tok = total_tok - known_tok_amt
    min_more_tok = max(
        0,
        min_players - known_tok_in,
        1 if rem_tok > 0 else 0,
    )
    if unk_in < min_more_tok:
        return None
    if known_tok_amt + min_more_tok * quantum > total_tok:
        return None
    if unk_in == 0 and rem_tok != 0:
        return None
    if unk_in == min_more_tok:
        # All unresolved inputs must be token inputs (each capped at MAX_TOKEN_TIER_OUTPUT_VALUE).
        max_in_sats = known_tok_sats + known_bch_sats + unk_in * tt.MAX_TOKEN_TIER_OUTPUT_VALUE
        if max_in_sats < total_out_sats + min_comp_fee:
            return None
    return quantum


def wallet_address_version(wallet):
    """O(1) ownership version token for Abstract_Wallet, or None for minimal test mocks."""
    if hasattr(wallet, '_recv_address_set_cached') and hasattr(wallet, '_change_address_set_cached'):
        return (
            getattr(wallet, '_address_set_generation', 0),
            len(wallet.get_receiving_addresses()),
            len(wallet.get_change_addresses()),
        )
    return None


def _foreign_addr_sig(wallet):
    ver = wallet_address_version(wallet)
    if ver is not None:
        return ('ver', ver)
    if hasattr(wallet, 'get_addresses'):
        return ('set', frozenset(wallet.get_addresses()))
    return None


def _token_fusion_tx_info(wallet, txid):
    """Cached (quantum, token_datas_tuple) for a wallet's token fusion tx, or None.

    Decodes memory-compact transactions through a temporary copy so `wallet.transactions`
    is never uncompacted in RAM.
    """
    cache = getattr(wallet, '_cashfusion_token_tx_cache', None)
    if cache is None:
        cache = {}
        try:
            wallet._cashfusion_token_tx_cache = cache
        except AttributeError:
            pass
    tx = wallet.transactions.get(txid)
    txo = getattr(wallet, 'txo', None)
    if tx is None or (txo is not None and txid not in txo):
        cache.pop(txid, None)
        fuz_cache = getattr(wallet, '_cashfusion_is_fuz_txid_cache', None)
        if isinstance(fuz_cache, dict):
            fuz_cache.pop(txid, None)
        return None
    if txid in cache:
        entry = cache[txid]
        if entry is None:
            return None
        addr_sig = _foreign_addr_sig(wallet)
        if entry[0] == 'foreign':
            if entry[1] is not None and entry[1] == addr_sig:
                return None
        elif entry[0] == 'owned':
            unresolved = entry[4] if len(entry) > 4 else ()
            if (entry[1] is not None and entry[1] == addr_sig
                    and not any(h in wallet.transactions for h in unresolved)):
                return (entry[2], entry[3])
        else:
            # Backward compatibility for raw (quantum, token_datas) tuples if present.
            return entry
    decoded = Transaction(tx.raw) if isinstance(tx, Transaction) and tx.is_memory_compact() else tx
    quantum = token_fusion_quantum(decoded, wallet=wallet)
    if quantum is None:
        cache[txid] = None
        fuz_cache = getattr(wallet, '_cashfusion_is_fuz_txid_cache', None)
        if isinstance(fuz_cache, dict):
            fuz_cache.pop(txid, None)
        return None
    addr_sig = _foreign_addr_sig(wallet)
    if not any(inp.get('address') is not None and wallet.is_mine(inp['address']) for inp in decoded.inputs()):
        if addr_sig is not None:
            cache[txid] = ('foreign', addr_sig)
        return None
    unresolved = frozenset(
        inp['prevout_hash'] for inp in decoded.inputs()
        if isinstance(inp.get('prevout_hash'), str) and inp['prevout_hash'] not in wallet.transactions
    )
    info = (quantum, tuple(decoded.token_datas()))
    cache[txid] = ('owned', addr_sig, info[0], info[1], unresolved) if addr_sig is not None else info
    return info


def is_remainder(wallet, coin):
    """True iff `coin` is a fungible remainder output of one of this wallet's token fusions."""
    info = _token_fusion_tx_info(wallet, coin['prevout_hash'])
    if info is None:
        return False
    quantum, token_datas = info
    token_data = coin.get('token_data')
    if token_data is None:
        n = coin.get('prevout_n')
        token_data = token_datas[n] if isinstance(n, int) and 0 <= n < len(token_datas) else None
    if token_data is None or token_data.bitfield != token.Structure.HasAmount:
        return False
    return not tt.is_fused_amount(token_data.amount, quantum)


def identity_outpoints(wallet):
    """Cached set of (txid, 0) token identity outpoints observable in `wallet.transactions`."""
    if not getattr(wallet, 'transactions', None):
        return frozenset()
    with wallet.lock:
        cached = getattr(wallet, '_token_identities', None)
        hist_gen = getattr(wallet, '_tx_history_generation', 0)
        txids = wallet.transactions.keys()
        if cached and len(cached) == 4:
            c_gen, c_len, c_keys, c_ids = cached
            if hist_gen > 0 and c_gen == hist_gen and c_len == len(txids):
                return c_ids
            if txids == c_keys:
                wallet._token_identities = (hist_gen, len(txids), c_keys, c_ids)
                return c_ids
            # A newly discovered identity can have descendants already in the wallet.
            # Rebuild on those additions and removals, but skip old history for ordinary receipts.
            if txids > c_keys:
                added = {h: wallet.transactions[h] for h in txids - c_keys}
                if not tt.find_identity_outputs(added, c_ids):
                    wallet._token_identities = (hist_gen, len(txids), frozenset(txids), c_ids)
                    return c_ids
        identities = tt.find_identity_outputs(wallet.transactions)
        wallet._token_identities = (hist_gen, len(txids), frozenset(txids), identities)
        return identities


def _is_coin_spendable(wallet, coin, identities, mempool_height, fuse_cb, *, allow_unconfirmed=False):
    return ((allow_unconfirmed or coin.get('height', 0) > 0) and not coin.get('slp_token')
            and (coin['prevout_hash'], coin['prevout_n']) not in identities
            and (not coin.get('coinbase')
                 or (fuse_cb and not wallet.is_coinbase_height_immature(coin['height'], mempool_height))))


def _token_groups(wallet, category=None):
    """Yield (same-address fungible-only coins, blocking_reasons_set) for each category under wallet.lock."""
    from .conf import Conf
    identities = identity_outpoints(wallet)
    mempool_height = wallet.get_local_height() + 1
    fuse_cb = Conf(wallet).autofuse_coinbase
    for addr in wallet.get_addresses():
        coins = wallet.get_addr_utxo(addr).values()
        groups = {}
        for coin in coins:
            if is_fungible_only(coin, category) and (coin['prevout_hash'], coin['prevout_n']) not in identities:
                groups.setdefault(coin['token_data'].id, []).append(coin)
        for cat, group in groups.items():
            # Frozen dust, NFTs (including NFT+FT coins) and foreign tokens can be left behind.
            # Never split fungible-only coins of the same category, including frozen ones.
            reasons = set()
            if addr in wallet.frozen_addresses:
                reasons.add('frozen_address')
            for coin in coins:
                td = coin.get('token_data')
                if coin.get('is_frozen_coin'):
                    if td is not None and td.bitfield == token.Structure.HasAmount and td.id == cat:
                        reasons.add('frozen_same_category')
                elif (not _is_coin_spendable(wallet, coin, identities, mempool_height, fuse_cb)
                      or (td is not None and not is_fungible_only(coin, cat))):
                    is_unconf = (coin.get('height', 0) <= 0 and not coin.get('slp_token')
                                 and (coin['prevout_hash'], coin['prevout_n']) not in identities
                                 and (td is None or is_fungible_only(coin, cat)))
                    reasons.add('unconfirmed_colocated' if is_unconf else 'colocated')
            yield group, reasons


def token_coins(wallet, category=None):
    """Confirmed fungible token coins on eligible addresses, including already fused coins."""
    with wallet.lock:
        return [coin for group, reasons in _token_groups(wallet, category) if not reasons for coin in group]


@dataclass
class TokenBalance:
    amount: int = 0
    count: int = 0
    unfused: list = field(default_factory=list)
    blocked: bool = False
    blocked_reasons: set = field(default_factory=set)
    blocked_coins: list = field(default_factory=list)


CoinPrepPlan = namedtuple('CoinPrepPlan', 'kind required state_sig title summary inputs token_outputs bch_outputs')


def _is_valid_ft(td):
    return td is not None and td.bitfield == token.Structure.HasAmount and 1 <= td.amount <= tt.MAX_TOKEN_AMOUNT


def build_coin_preparation_tx(wallet, config, plan):
    """Build and verify an unsigned self-send Transaction for `plan`."""
    if not (can_fuse_from(wallet) and can_fuse_to(wallet)) or not plan.inputs:
        raise ValueError(_("Cannot build CashTokenFusion preparation transaction."))
    with wallet.lock:
        ids, mem_h = identity_outpoints(wallet), wallet.get_local_height() + 1
        allow_u = not (config is not None and config.get('confirmed_only', False))
        from .conf import Conf
        fuse_cb = Conf(wallet).autofuse_coinbase
        live_by_op, in_tok = {}, {}
        for coin in plan.inputs:
            op = (coin['prevout_hash'], coin['prevout_n'])
            if op in live_by_op:
                continue
            addr = coin['address']
            live = None if addr in wallet.frozen_addresses else wallet.get_addr_utxo(addr).get(f"{op[0]}:{op[1]}")
            if not live or live.get('is_frozen_coin') or not _is_coin_spendable(wallet, live, ids, mem_h, fuse_cb, allow_unconfirmed=allow_u):
                raise ValueError(_("A selected coin is no longer spendable."))
            td = live.get('token_data')
            if td is not None:
                if not _is_valid_ft(td):
                    raise ValueError(_("Coin preparation cannot touch NFTs or invalid tokens."))
                in_tok[td.id] = in_tok.get(td.id, 0) + td.amount
            live_by_op[op] = dict(live)

        live_inputs = list(live_by_op.values())
        need, in_addrs, fresh = len(plan.token_outputs) + len(plan.bch_outputs) + 1, {c['address'] for c in live_inputs}, []
        for _i in range(16):
            more = [] if len(fresh) >= need else wallet.reserve_change_addresses(need - len(fresh), temporary=True)
            if not more:
                break
            fresh.extend(a for a in more if a not in wallet.frozen_addresses and a not in in_addrs)
        if len(fresh) < need or any(not _is_valid_ft(td) for td, _s in plan.token_outputs):
            raise ValueError(_("Cannot allocate outputs for coin preparation."))

        addrs = iter(fresh)
        outputs = [(TYPE_ADDRESS, next(addrs), int(s)) for _td, s in plan.token_outputs] + [(TYPE_ADDRESS, next(addrs), int(s)) for s in plan.bch_outputs]
        i_chg, chg_addr = len(outputs), next(addrs)
        outputs.append((TYPE_ADDRESS, chg_addr, '!'))
        token_datas = [td for td, _s in plan.token_outputs] + [None] * (len(plan.bch_outputs) + 1)

        fee_fn = config.estimate_fee if (config is not None and config.fee_per_kb() is not None) else (lambda sz: max(int(sz), 250))
        tx = wallet.make_unsigned_transaction(live_inputs, outputs, config, fixed_fee=fee_fn, token_datas=token_datas, bip69_sort=False)
        if tx._outputs and tx._outputs[i_chg][1] == chg_addr and tx._outputs[i_chg][2] < calc_dust(chg_addr, None):
            if tx._outputs[i_chg][2] + tx.get_fee() > max(2000, tx.estimated_size() * 50):
                raise ValueError(_("Preparation transaction change is below dust with excessive fee."))
            del tx._outputs[i_chg], tx._token_datas[i_chg]
            tx.invalidate_common_sighash_cache()

        tx.BIP69_sort()
        tx_outs, tx_tds, out_tok = tx.outputs(), tx.token_datas(), {}
        for (otype, addr, val), td in zip(tx_outs, tx_tds):
            if otype != TYPE_ADDRESS or not isinstance(addr, Address) or not wallet.is_mine(addr) or val < calc_dust(addr, td) or (td is not None and not _is_valid_ft(td)):
                raise RuntimeError('Coin preparation produced an unsafe output.')
            if td is not None:
                out_tok[td.id] = out_tok.get(td.id, 0) + td.amount
        if not tx_outs or len(tx_outs) != len(tx_tds) or in_tok != out_tok or not 0 < tx.get_fee() <= max(5000, tx.estimated_size() * 50):
            raise RuntimeError('Coin preparation verification failed.')
        return tx


def colocated_bch_coins(wallet, addresses):
    """Confirmed, unfrozen, non-token, non-SLP, non-identity plain BCH coins sharing `addresses`."""
    if not addresses or not hasattr(wallet, 'get_addr_utxo'):
        return []
    from .conf import Conf
    with wallet.lock:
        identities = identity_outpoints(wallet)
        mempool_height = wallet.get_local_height() + 1
        fuse_cb = Conf(wallet).autofuse_coinbase
        return [c for addr in addresses if addr not in wallet.frozen_addresses
                for c in wallet.get_addr_utxo(addr).values()
                if not c.get('token_data') and not c.get('is_frozen_coin')
                and _is_coin_spendable(wallet, c, identities, mempool_height, fuse_cb)]


def outpoints(coins):
    return frozenset((coin['prevout_hash'], coin['prevout_n']) for coin in coins)


def choose_token_coins(coins, token_tiers, rng, no_cluster_txids=(), coloc_counts=None, max_coloc=MAX_BCH_COINS):
    """Randomly pick up to MAX_OWN_TOKEN_INPUTS coins that jointly fit a supported quantum.

    Coins sharing an address are kept atomic so reused addresses are never split across rounds.
    Distinct-address buckets whose `prevout_hash` appears in `no_cluster_txids` (prior
    CashTokenFusion transactions) are not co-spent, avoiding clustering sibling remainders or
    fused outputs from the same round. When `coloc_counts` ({address: plain_bch_count}) is given,
    cumulative co-located plain BCH inputs across chosen distinct addresses are capped at `max_coloc`.
    """
    no_cluster = set(no_cluster_txids)
    by_addr = {}
    buckets = []
    for coin in coins:
        addr = coin.get('address')
        if addr is None:
            buckets.append((None, [coin]))
        else:
            if addr not in by_addr:
                bucket = []
                by_addr[addr] = bucket
                buckets.append((addr, bucket))
            by_addr[addr].append(coin)
    rng.shuffle(buckets)
    chosen = []
    chosen_fusion_txids = set()
    used_coloc = 0
    for addr, bucket in buckets:
        if len(chosen) + len(bucket) > tt.MAX_OWN_TOKEN_INPUTS:
            continue
        bucket_coloc = coloc_counts.get(addr, 0) if (coloc_counts and addr is not None) else 0
        if used_coloc + bucket_coloc > max_coloc:
            continue
        bucket_fusion_txids = {c['prevout_hash'] for c in bucket
                               if 'prevout_hash' in c and c['prevout_hash'] in no_cluster}
        if chosen and (chosen_fusion_txids & bucket_fusion_txids):
            continue
        together = chosen + bucket
        if eligible_quanta(((c['token_data'], c['value']) for c in together), token_tiers):
            chosen = together
            chosen_fusion_txids.update(bucket_fusion_txids)
            used_coloc += bucket_coloc
            if len(chosen) == tt.MAX_OWN_TOKEN_INPUTS:
                break
    return chosen


def bch_needed(coins):
    return max(BCH_AT_LEAST, BCH_FOR_ONE_COIN - BCH_LESS_PER_COIN * (coins - 1))


def choose_bch_coins(buckets, is_fused, rng, max_coins=MAX_BCH_COINS, seed_coins=(), avoid_txids=(),
                     strict_avoid=False, max_extra_dups=None, exhausted_out=None):
    """Pick plain BCH coins (preferring fused buckets <= BCH_MAX) to fund a token fusion.

    When `strict_avoid` is True, buckets containing any coin whose `prevout_hash` is in
    `avoid_txids` are excluded rather than merely deprioritized (preventing co-spending
    remainders or multi-round fused tokens with plain BCH from the same CashTokenFusion tx).
    When `max_extra_dups` is given, limits cumulative same-address extra coins (`len(bucket) - 1`)
    across selected buckets so `i - d <= max_components - MIN_TX_COMPONENTS` holds.
    """
    seed = list(seed_coins)
    if max_coins < 1 or len(seed) > max_coins or (max_extra_dups is not None and max_extra_dups < 0):
        return []
    avoid = set(avoid_txids)

    def value(coins):
        return sum(coin['value'] for coin in coins)

    def enough(coins, distinct):
        return bool(coins) and value(coins) >= bch_needed(max(1, distinct))

    def linked(coins):
        return bool(avoid) and any(coin.get('prevout_hash') in avoid for coin in coins)

    if strict_avoid and linked(seed):
        return []
    usable = [(address, list(coins)) for address, coins in buckets
              if len(seed) + len(coins) <= max_coins
              and (max_extra_dups is None or len(coins) - 1 <= max_extra_dups)
              and (not strict_avoid or not linked(coins))]
    if rng is not None:
        rng.shuffle(usable)
    ordinary, very_large = [], []
    for address, coins in usable:
        (ordinary if value(coins) <= BCH_MAX else very_large).append((address, coins))

    seed_txids = {c['prevout_hash'] for c in seed if 'prevout_hash' in c}
    rem_coins = max_coins - len(seed)
    seed_val = value(seed)

    def _try_greedy(pool):
        by_size = sorted(pool, key=lambda bucket: (linked(bucket[1]), -value(bucket[1])))
        orders = (
            (sorted(pool, key=lambda bucket: (linked(bucket[1]), -int(is_fused(bucket[0])))), by_size)
            if rng is not None else (by_size,)
        )
        deferred_candidates = []
        for order in orders:
            chosen = list(seed)
            chosen_txids = set(seed_txids)
            distinct = 0
            used_dups = 0
            deferred = []
            for _address, coins in order:
                if enough(chosen, distinct) and (len(chosen) >= 2 or linked(coins)):
                    break
                extra_dups = max(0, len(coins) - 1)
                if (len(chosen) + len(coins) <= max_coins
                        and (max_extra_dups is None or used_dups + extra_dups <= max_extra_dups)):
                    coin_txids = {c['prevout_hash'] for c in coins if 'prevout_hash' in c}
                    if chosen_txids and (coin_txids & chosen_txids):
                        deferred.append((coins, coin_txids, extra_dups))
                        continue
                    chosen.extend(coins)
                    chosen_txids.update(coin_txids)
                    distinct += 1
                    used_dups += extra_dups
            if enough(chosen, distinct):
                return chosen, ()
            deferred_candidates.append((chosen, chosen_txids, distinct, used_dups, deferred))
        return None, deferred_candidates

    def _subset_select(pool, allow_siblings):
        if rem_coins <= 0:
            return None, False
        if not allow_siblings:
            all_entries = []
            for idx, (_addr, coins) in enumerate(pool):
                k = len(coins)
                if not 1 <= k <= rem_coins:
                    continue
                b_txids = frozenset(c['prevout_hash'] for c in coins if 'prevout_hash' in c)
                if b_txids & seed_txids:
                    continue
                all_entries.append((value(coins), linked(coins), k, idx, b_txids))
            if not all_entries:
                return None, False
            lcm_k = 1
            for _k in range(2, rem_coins + 1):
                lcm_k = lcm_k * _k // math.gcd(lcm_k, _k)
            all_entries.sort(key=lambda e: (-(e[0] * (lcm_k // e[2])), e[1], e[2], e[3]))
            deduped = []
            seen_exact = set()
            for entry in all_entries:
                _val, is_lnk, k, _idx, b_txids = entry
                if b_txids:
                    ekey = (k, is_lnk, b_txids)
                    if ekey in seen_exact:
                        continue
                    seen_exact.add(ekey)
                deduped.append(entry)
            txid_freq = {}
            for _val, _lnk, _k, _idx, b_txids in deduped:
                for t in b_txids:
                    txid_freq[t] = txid_freq.get(t, 0) + 1
            free_counts = {}
            candidates = []
            for entry in deduped:
                _val, is_lnk, k, _idx, b_txids = entry
                if not any(txid_freq[t] > 1 for t in b_txids):
                    fkey = (k, is_lnk)
                    if free_counts.get(fkey, 0) >= rem_coins // k:
                        continue
                    free_counts[fkey] = free_counts.get(fkey, 0) + 1
                candidates.append(entry)
            if not candidates:
                return None, False
            n_cands = len(candidates)
            best = None  # ((has_linked, -tot), idxs_tuple)
            nodes = 0
            node_limit = 10_000
            exhausted = False

            def dfs(pos, ac, d, tot, has_lnk, used_t, chosen_idxs):
                nonlocal best, nodes, exhausted
                if ac > 0 and tot >= bch_needed(max(1, d)):
                    score = (has_lnk, -tot)
                    if best is None or score < best[0]:
                        best = (score, chosen_idxs)
                cap = rem_coins - ac
                if cap <= 0 or pos >= n_cands:
                    return
                if nodes >= node_limit:
                    exhausted = True
                    return
                if best is not None and not best[0][0] and has_lnk:
                    return
                min_target = bch_needed(max(1, d + cap))
                for j in range(pos, n_cands):
                    if nodes >= node_limit:
                        exhausted = True
                        return
                    c_val, c_lnk, c_k, c_idx, c_txids = candidates[j]
                    max_rem = (c_val * cap + c_k - 1) // c_k
                    if tot + max_rem < min_target:
                        break
                    if best is not None and has_lnk == best[0][0] and tot + max_rem <= -best[0][1]:
                        break
                    nac, nd = ac + c_k, d + 1
                    if nac > rem_coins or (max_extra_dups is not None and nac - nd > max_extra_dups):
                        continue
                    if c_txids and (c_txids & used_t):
                        continue
                    n_lnk = has_lnk or c_lnk
                    if best is not None and not best[0][0] and n_lnk:
                        continue
                    nodes += 1
                    dfs(j + 1, nac, nd, tot + c_val, n_lnk,
                        used_t | c_txids if c_txids else used_t,
                        chosen_idxs + (c_idx,))

            dfs(0, 0, 0, seed_val, False, frozenset(), ())
            if best is None:
                return None, exhausted
            return seed + [c for i in best[1] for c in pool[i][1]], exhausted

        by_k = {}
        for idx, (_addr, coins) in enumerate(pool):
            k = len(coins)
            if 1 <= k <= rem_coins:
                by_k.setdefault(k, []).append((value(coins), idx))
        dp = {(0, 0): (seed_val, ())}
        for k, entries in by_k.items():
            entries.sort(key=lambda e: (-e[0], e[1]))
            for val, idx in entries[:rem_coins // k]:
                for (ac, d), (tot, idxs) in list(dp.items()):
                    nac, nd = ac + k, d + 1
                    if nac <= rem_coins and (max_extra_dups is None or nac - nd <= max_extra_dups):
                        ntot = tot + val
                        prev = dp.get((nac, nd))
                        if prev is None or ntot > prev[0]:
                            dp[(nac, nd)] = (ntot, idxs + (idx,))
        best = None
        for (ac, d), (tot, idxs) in dp.items():
            if ac > 0 and tot >= bch_needed(max(1, d)):
                cand_coins = [c for i in idxs for c in pool[i][1]]
                seen_t = set(seed_txids)
                has_sib = False
                for i in idxs:
                    b_t = {c['prevout_hash'] for c in pool[i][1] if 'prevout_hash' in c}
                    if b_t & seen_t:
                        has_sib = True
                        break
                    seen_t.update(b_t)
                score = (linked(cand_coins), has_sib, -tot)
                if best is None or score < best[0]:
                    best = (score, seed + cand_coins)
        return (best[1] if best is not None else None), False

    def _best_safe_large(*, allow_avoid=True):
        cands = []
        for _address, coins in very_large:
            is_lnk = linked(coins)
            if not allow_avoid and is_lnk:
                continue
            if seed_txids and (seed_txids & {c['prevout_hash'] for c in coins if 'prevout_hash' in c}):
                continue
            cands.append((is_lnk, value(coins), coins))
        if not cands:
            return None
        return min(cands, key=lambda r: (r[0], r[1]))[2]

    def _try_ordinary(pool, *, allow_seed_linked, allow_avoid_large_on_exh):
        if not pool:
            return None, False
        picked, deferred_candidates = _try_greedy(pool)
        if picked is not None:
            return picked, False
        picked, exhausted = _subset_select(pool, allow_siblings=False)
        if picked is not None:
            return picked, False
        if seed and (allow_seed_linked or not linked(seed)) and enough(seed, 0):
            return seed, False
        safe_large = _best_safe_large(allow_avoid=(allow_avoid_large_on_exh if exhausted else False))
        if safe_large is not None:
            return seed + safe_large, False
        if exhausted:
            # Never permit sibling linkage when the conflict-free search was inconclusive.
            return None, True
        for chosen, chosen_txids, distinct, used_dups, deferred in deferred_candidates:
            for coins, coin_txids, extra_dups in deferred:
                if enough(chosen, distinct):
                    break
                if (len(chosen) + len(coins) <= max_coins
                        and (max_extra_dups is None or used_dups + extra_dups <= max_extra_dups)):
                    chosen.extend(coins)
                    chosen_txids.update(coin_txids)
                    distinct += 1
                    used_dups += extra_dups
            if enough(chosen, distinct):
                return chosen, False
        sib_picked, _ = _subset_select(pool, allow_siblings=True)
        return sib_picked, False

    if avoid and ordinary:
        picked, exhausted = _try_ordinary(
            [b for b in ordinary if not linked(b[1])],
            allow_seed_linked=False,
            allow_avoid_large_on_exh=False,
        )
        if picked is not None:
            return picked
        if exhausted:
            if exhausted_out is not None:
                exhausted_out.append(True)
            return []
    if ordinary:
        picked, exhausted = _try_ordinary(
            ordinary,
            allow_seed_linked=True,
            allow_avoid_large_on_exh=(not strict_avoid),
        )
        if picked is not None:
            return picked
        if exhausted:
            if exhausted_out is not None:
                exhausted_out.append(True)
            return []
    if seed and enough(seed, 0):
        return seed
    best_large = min(
        (coins for _address, coins in very_large),
        key=lambda coins: (
            linked(coins),
            bool(seed_txids & {c['prevout_hash'] for c in coins if 'prevout_hash' in c}),
            value(coins),
        ),
        default=None,
    )
    return seed + best_large if best_large is not None else []


def _can_fund_with_seed(buckets, seed, max_coins=MAX_BCH_COINS, avoid_txids=(), strict_avoid=False,
                        max_extra_dups=None, exhausted_out=None):
    """True iff `seed` plus some subset of `buckets` within `max_coins` satisfies `choose_bch_coins`."""
    return bool(choose_bch_coins(buckets, lambda _a: 0, None, max_coins=max_coins,
                                 seed_coins=seed, avoid_txids=avoid_txids, strict_avoid=strict_avoid,
                                 max_extra_dups=max_extra_dups, exhausted_out=exhausted_out))


# --- server config & inspection

def token_tiers_from_json(text):
    """Parse and validate a JSON list of CashTokenFusion category/quantum definitions."""
    try:
        entries = json.loads(text)
    except ValueError as e:
        raise ValueError('CashTokenFusion config is not valid JSON: %s' % e) from e
    if not isinstance(entries, list):
        raise ValueError('CashTokenFusion config must be a JSON list')
    if len(entries) > tt.MAX_SERVER_TOKEN_TIERS:
        raise ValueError('CashTokenFusion config exceeds maximum of %d tiers' % tt.MAX_SERVER_TOKEN_TIERS)
    token_tiers = []
    allowed = {'category', 'quantum', *TOKEN_TIER_DEFAULTS}
    for number, entry in enumerate(entries, 1):
        where = 'entry %d' % number
        if not isinstance(entry, dict) or not {'category', 'quantum'} <= set(entry) <= allowed:
            raise ValueError('%s: needs a category and a quantum, and may set %s' % (where,
                                                                                     ', '.join(TOKEN_TIER_DEFAULTS)))
        fields = dict(TOKEN_TIER_DEFAULTS, **entry)
        raw_cat = fields['category']
        is_wildcard = raw_cat == '*'
        if is_wildcard:
            fields['category'] = tt.WILDCARD_CATEGORY
        else:
            try:
                fields['category'] = category_bytes(raw_cat)
            except (TypeError, ValueError):
                raise ValueError('%s: the category must be 64 hex digits or "*"' % where) from None
            if tt.is_wildcard_category(fields['category']):
                raise ValueError('%s: use "*" for a wildcard category' % where)
        if any(not isinstance(fields[name], int) or isinstance(fields[name], bool) or fields[name] < 0
               for name in fields if name != 'category'):
            raise ValueError('%s: every number must be a whole number, zero or more' % where)
        try:
            token_tier = token_pb.TokenTier(**fields)
            tt.check_token_tier(token_tier, allow_wildcard=is_wildcard)
        except (FusionError, ValueError) as e:
            raise ValueError('%s: %s' % (where, e.args[0])) from None
        token_tiers.append(token_tier)
    tt.validate_token_tiers(token_tiers, err_cls=ValueError, wrap_tier_err=True)
    return token_tiers


def waiting_at(server):
    pools = {}
    lock = getattr(server, 'lock', None)
    with (lock if lock is not None else nullcontext()):
        items = [(key, len(pool.pool) + len(pool.queue))
                 for key, pool in list(server.waiting_pools.items())
                 if pool.pool or pool.queue]
    for key, count in items:
        name = ('%d %s %d' % (key.tier, category_hex(key.category), key.quantum) if isinstance(key, tuple)
                else str(key))
        pools[name] = count
    return pools


def waiting_clients_count(server):
    """Count unique waiting client threads across all pools of `server`."""
    lock = getattr(server, 'lock', None)
    with (lock if lock is not None else nullcontext()):
        clients = set()
        for pool in server.waiting_pools.values():
            clients.update(pool.pool)
            clients.update(pool.queue)
        return len(clients)


def _group_tier_eligible(cand_coins, token_tiers):
    """True iff `cand_coins` satisfies token count and at least one tier in `token_tiers` (ignoring BCH dust)."""
    if not cand_coins or len(cand_coins) > tt.MAX_OWN_TOKEN_INPUTS:
        return False
    if token_tiers is None:
        return True
    amounts = [c['token_data'].amount for c in cand_coins]
    return any(
        all(tt.is_token_tier_coin(c['token_data'], c['value'], tier) for c in cand_coins)
        and 1 <= sum(a // q for a in amounts) <= tt.max_safe_units(tier)
        for q, tier in token_tiers.items()
    )


def _group_too_many_token_coins(cand_coins, token_tiers):
    """True iff an atomic same-address token group exceeds MAX_OWN_TOKEN_INPUTS while coins fit a tier."""
    if len(cand_coins) <= tt.MAX_OWN_TOKEN_INPUTS:
        return False
    if token_tiers is None:
        return True
    return any(
        all(tt.is_token_tier_coin(c['token_data'], c['value'], tier) for c in cand_coins)
        for tier in token_tiers.values()
    )


def _group_funding_limits(cand_coins, colocated, token_tiers=None, max_components=MAX_COMPONENTS, *,
                          reject_reason_out=None):
    """Return `(seed, max_bch, max_extra_dups)` for `cand_coins` or None if structurally/tier ineligible."""
    if not cand_coins:
        return None
    if len(cand_coins) > tt.MAX_OWN_TOKEN_INPUTS:
        if reject_reason_out is not None and _group_too_many_token_coins(cand_coins, token_tiers):
            reject_reason_out.append('too_many_token_coins')
        return None
    if token_tiers is not None:
        amounts = [c['token_data'].amount for c in cand_coins]
        fitting_quanta = [
            q for q, tier in token_tiers.items()
            if all(tt.is_token_tier_coin(c['token_data'], c['value'], tier) for c in cand_coins)
            and 1 <= sum(a // q for a in amounts) <= tt.max_safe_units(tier)
        ]
        if not fitting_quanta:
            return None
        min_tok_slots = min(
            sum(1 for a in amounts if a % q)
            + max(min(2, sum(a // q for a in amounts)),
                  -(-sum(a // q for a in amounts) // token_tiers[q].max_units))
            for q in fitting_quanta
        )
    else:
        min_tok_slots = 1
    max_bch = min(MAX_BCH_COINS, max_components - len(cand_coins) - min_tok_slots - MIN_PLAIN_OUTPUTS)
    chosen_addrs = {c['address'] for c in cand_coins if c.get('address') is not None}
    seed = [c for a in chosen_addrs for c in colocated.get(a, ())]
    if len(seed) > max_bch:
        if reject_reason_out is not None and seed:
            reject_reason_out.append('dusted')
        return None
    base_distinct = len(chosen_addrs) + sum(1 for c in cand_coins if c.get('address') is None)
    max_extra_dups = (max_components - MIN_TX_COMPONENTS) - (len(cand_coins) + len(seed) - base_distinct)
    if max_extra_dups < 0:
        if reject_reason_out is not None and seed:
            reject_reason_out.append('dusted')
        return None
    return seed, max_bch, max_extra_dups


def _pruned_pair_upper_bound_possible(single_groups, colocated, usable, *,
                                      token_tiers=None, max_components=MAX_COMPONENTS):
    """Check per compatible `(s1_len, s2_len)` seed-count pair whether a pruned 2-group pair could be funded."""
    max_pair_bch = min(MAX_BCH_COINS, max_components - 2 - 1 - MIN_PLAIN_OUTPUTS)
    if max_pair_bch < 1:
        return False
    by_slen = {}
    for g in single_groups:
        if token_tiers is not None:
            c = g[0]
            if not any(tt.is_token_tier_coin(c['token_data'], c.get('value', tier.output_value), tier)
                       for tier in token_tiers.values()):
                continue
        s = colocated[g[0]['address']]
        s_len = len(s)
        if s_len <= max_pair_bch:
            by_slen.setdefault(s_len, []).append(sum(c['value'] for c in s))
    for vals in by_slen.values():
        vals.sort(reverse=True)
    slens = sorted(by_slen)
    for i, c1 in enumerate(slens):
        v1 = by_slen[c1]
        for c2 in slens[i:]:
            k_seed = c1 + c2
            if k_seed == 0 or k_seed > max_pair_bch:
                continue
            pair_extra_dups = (max_components - MIN_TX_COMPONENTS) - k_seed
            if pair_extra_dups < 0:
                continue
            if c1 == c2:
                if len(v1) < 2:
                    continue
                top_val = v1[0] + v1[1]
            else:
                top_val = v1[0] + by_slen[c2][0]
            if top_val <= 0:
                continue
            synth_seed = [{'value': top_val}] + [{'value': 0}] * (k_seed - 1)
            if _can_fund_with_seed(usable, synth_seed, max_coins=max_pair_bch, max_extra_dups=pair_extra_dups):
                return True
    return False


def _wallet_provenance_key(wallet):
    """Lightweight O(1) snapshot of wallet history, ownership and depth settings under wallet.lock."""
    with getattr(wallet, 'lock', nullcontext()):
        txs = getattr(wallet, 'transactions', None)
        txo = getattr(wallet, 'txo', None)
        depth = get_fuse_depth(wallet) if hasattr(wallet, 'storage') else DEFAULT_FUSE_DEPTH
        return (
            getattr(wallet, '_tx_history_generation', 0),
            len(txs) if txs is not None else 0,
            len(txo) if txo is not None else 0,
            wallet_address_version(wallet),
            depth,
        )


def _two_group_candidates(cat_groups, colocated, fusion_txids, external_txids=(), token_tiers=None):
    """Select representative 1-coin token groups per co-located BCH count class.

    Returns `(candidates, pruned)` where `pruned` is True iff any eligible group was omitted.
    For up to 40 eligible groups, returns every group without pruning (exact pairwise check).
    For larger wallets, retains per-`s_len` value leaders, external-conflict-free leaders,
    per-external-txid leaders, and (when `token_tiers` is given) smallest-token-amount leaders.
    """
    ext = set(external_txids)
    by_seed_len = {}
    eligible = []
    for g in cat_groups:
        if token_tiers is not None:
            c = g[0]
            if not any(tt.is_token_tier_coin(c['token_data'], c.get('value', tier.output_value), tier)
                       for tier in token_tiers.values()):
                continue
        s_len = len(colocated[g[0]['address']])
        if s_len <= MAX_BCH_COINS:
            by_seed_len.setdefault(s_len, []).append(g)
            eligible.append(g)
    if len(eligible) <= 40:
        return eligible, False
    top = []
    seen = set()

    def add_group(g):
        gid = id(g)
        if gid not in seen:
            seen.add(gid)
            top.append(g)

    def add_ext_leaders(ordered):
        ext_free = 0
        seen_conflicts = set()
        for g in ordered:
            fg = fusion_txids.intersection(c['prevout_hash'] for c in g)
            conflict = frozenset(fg & ext)
            if not conflict:
                if ext_free < 2:
                    add_group(g)
                    ext_free += 1
            elif conflict not in seen_conflicts and len(seen_conflicts) < 16:
                add_group(g)
                seen_conflicts.add(conflict)

    for s_len in sorted(by_seed_len):
        bucket = by_seed_len[s_len]
        bucket.sort(key=lambda g: sum(c['value'] for c in colocated[g[0]['address']]), reverse=True)
        picked = bucket[:2]
        for g in picked:
            add_group(g)
        if len(picked) == 2:
            f0 = fusion_txids.intersection(c['prevout_hash'] for c in picked[0])
            f1 = fusion_txids.intersection(c['prevout_hash'] for c in picked[1])
            if f0 & f1:
                for extra in bucket[2:]:
                    if not (f0 & fusion_txids.intersection(c['prevout_hash'] for c in extra)):
                        add_group(extra)
                        break
        if ext:
            add_ext_leaders(bucket)
        if token_tiers:
            by_tok = sorted(bucket, key=lambda g: (sum(c['token_data'].amount for c in g),
                                                   -sum(c['value'] for c in colocated[g[0]['address']])))
            for g in by_tok[:2]:
                add_group(g)
            if ext:
                add_ext_leaders(by_tok)
    return top, len(top) < len(eligible)


def _compatible_two_group_pairs(cat_groups, colocated, fusion_txids, usable, token_tiers=None):
    """Return `(pairs, pruned)` for non-conflicting 1-coin token-group pairs at the same depth."""
    ext_txids = {c['prevout_hash'] for _a, cs in usable for c in cs if 'prevout_hash' in c}
    top, pruned = _two_group_candidates(cat_groups, colocated, fusion_txids, ext_txids, token_tiers=token_tiers)
    pairs = []
    for i, g1 in enumerate(top):
        f1 = fusion_txids.intersection(c['prevout_hash'] for c in g1)
        for g2 in top[i + 1:]:
            f2 = fusion_txids.intersection(c['prevout_hash'] for c in g2)
            if f1 & f2:
                continue
            pairs.append((g1 + g2, f1 | f2))
    return pairs, pruned


# --- plugin manager

class TokenFusing(PrintError):
    """Per-plugin coordinator for CashTokenFusion wallets, autofuse loop, and daemon server."""

    def __init__(self, plugin):
        self.plugin = plugin
        self.autofusing_wallets = weakref.WeakKeyDictionary()   # wallet -> password (plugin.lock)
        self._autofuse_gen = weakref.WeakKeyDictionary()        # wallet -> monotonic registration generation (plugin.lock)
        self.next_auto = weakref.WeakKeyDictionary()            # wallet -> {hex_id: earliest_time}
        self._last_auto_sig = weakref.WeakKeyDictionary()       # wallet -> {hex_id: (started_at, coin_sig)}
        self._prompted_prep_sig = weakref.WeakKeyDictionary()   # wallet -> last auto-prompted CoinPrepPlan.state_sig
        self.on_prepare_needed = None                           # optional callback(wallet, plan) registered by GUI
        self.nothing_fits = weakref.WeakKeyDictionary()         # wallet -> {hex_id: (until, unfused_ops, bch_ops, tiers_ver)}
        self.server = None
        self._draining_servers = []   # [(server, set(controllers), set(coverts))] still exiting after stop_server()
        self._tiers_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._rng_lock = threading.Lock()
        self._server_lock = threading.Lock()
        self._server_status = (None, True, ('Ok', ''))
        self._tiers_cache = None      # (server, genesis_hash, fetched_at, {hex_id: (TokenTier, ...)}, params_key)
        self._tiers_error = None      # (server, genesis_hash, fetched_at, message)
        self._tiers_error_pub_seq = None  # publication seq that wrote _tiers_error
        self._tiers_fetching = None   # (fetch_id, (server, genesis_hash), req_seq) while background query is running
        self._tiers_fetch_seq = 0
        self._tiers_req_seq = 0       # common monotonic request generation across discovery, greetings & switches
        self._tiers_published_req_seq = 0  # highest request generation that published tiers, error, status, or switch
        self._tiers_callbacks = []    # pending on_done callbacks for active _tiers_fetching
        self._tiers_version = 0
        self._server_change_seq = 0   # monotonic counter incremented only on endpoint transitions
        self.rng = random.Random(secrets.token_bytes(32))
        self.clock = time.monotonic

    @property
    def server_status(self):
        cur = self.get_server()
        with self._tiers_lock:
            srv, good, tup = self._server_status
            if srv != cur:
                return (True, ('Ok', ''))
            return (good, tup)

    @server_status.setter
    def server_status(self, value):
        good, tup = value
        with self._tiers_lock:
            self._server_status = (self.get_server(), bool(good), tuple(tup))

    def _rng(self):
        with self._rng_lock:
            return random.Random(self.rng.getrandbits(64))

    def diagnostic_name(self):
        return 'TokenFusing'

    def get_server(self):
        return get_server(self.plugin.config)

    def _reset_server_state_locked(self):
        """Reset server status/tier discovery state while holding _tiers_lock."""
        cur = self.get_server()
        self._server_status = (cur, True, ('Ok', ''))
        self._tiers_cache = None
        self._tiers_error = None
        self._tiers_error_pub_seq = None
        self._tiers_version += 1
        self._server_change_seq += 1
        self._tiers_req_seq += 1
        self._tiers_published_req_seq = self._tiers_req_seq
        self._tiers_fetching = None
        self._tiers_callbacks = []
        return cur, self._tiers_version, self._server_change_seq

    def _prune_nothing_fits(self, min_tiers_ver):
        """Remove negative-eligibility cache entries older than `min_tiers_ver`."""
        with self._state_lock:
            if min_tiers_ver is None:
                self.nothing_fits.clear()
                return
            for w, cats in list(self.nothing_fits.items()):
                for h, entry in list(cats.items()):
                    if len(entry) <= 3 or entry[3] < min_tiers_ver:
                        cats.pop(h, None)
                if not cats:
                    self.nothing_fits.pop(w, None)

    def _finish_server_changed(self, new_server=None, new_tiers_ver=None, server_change_seq=None):
        """Prune stale negative-eligibility entries and stop fusions for prior endpoints (outside _tiers_lock)."""
        self._prune_nothing_fits(new_tiers_ver)
        self.stop_fusions('CashTokenFusion server changed', exclude_server=new_server,
                          expected_server_seq=server_change_seq)

    def begin_server_request(self, server=None):
        """Allocate a monotonic request generation shared by discovery queries and live greetings."""
        with self._tiers_lock:
            cur = self.get_server()
            if server is not None and server != cur:
                return -1
            self._tiers_req_seq += 1
            return self._tiers_req_seq

    def tiers_version(self):
        with self._tiers_lock:
            return self._tiers_version

    def set_server(self, host, port, ssl=False):
        changed_state = None
        with self._tiers_lock:
            old = self.get_server()
            set_server(self.plugin.config, host, port, ssl)
            if old != self.get_server():
                changed_state = self._reset_server_state_locked()
        if changed_state is not None:
            self._finish_server_changed(new_server=changed_state[0], new_tiers_ver=changed_state[1],
                                        server_change_seq=changed_state[2])

    def reset_server(self):
        changed_state = None
        with self._tiers_lock:
            old = self.get_server()
            reset_server(self.plugin.config)
            if old != self.get_server():
                changed_state = self._reset_server_state_locked()
        if changed_state is not None:
            self._finish_server_changed(new_server=changed_state[0], new_tiers_ver=changed_state[1],
                                        server_change_seq=changed_state[2])

    def update_server_tiers(self, server, genesis_hash, tiers_by_hex, params_key=None, req_seq=None):
        if server != self.get_server() or genesis_hash != get_current_genesis_hash():
            return None
        changed = False
        with self._tiers_lock:
            if server != self.get_server() or genesis_hash != get_current_genesis_hash():
                return None
            if req_seq is None:
                self._tiers_req_seq += 1
                req_seq = self._tiers_req_seq
            elif req_seq < self._tiers_published_req_seq:
                return None
            new_tiers = dict(tiers_by_hex)
            prev = self._tiers_cache
            prev_params = prev[4] if (prev is not None and len(prev) > 4) else None
            effective_params = params_key if params_key is not None else prev_params
            if (prev is None or prev[:2] != (server, genesis_hash)
                    or prev[3] != new_tiers
                    or (params_key is not None and prev_params != params_key)):
                self._tiers_version += 1
                changed = True
            self._tiers_cache = (server, genesis_hash, self.clock(), new_tiers, effective_params)
            self._tiers_error = None
            self._tiers_error_pub_seq = None
            self._tiers_published_req_seq = req_seq
            self._server_status = (server, True, ('Ok', ''))
            assigned_ver = self._tiers_version
        if changed:
            self._prune_nothing_fits(assigned_ver)
        return assigned_ver

    def _server_tiers_info_locked(self, server):
        if server is None:
            return 'none', {}, ''
        key = (server, get_current_genesis_hash())
        now = self.clock()
        if (self._tiers_fetching is not None and self._tiers_fetching[1] == key
                and self._tiers_fetching[2] >= self._tiers_published_req_seq):
            return 'loading', {}, ''
        has_cache = self._tiers_cache is not None and self._tiers_cache[:2] == key
        has_err = self._tiers_error is not None and self._tiers_error[:2] == key
        if has_cache and now - self._tiers_cache[2] <= SERVER_TIERS_TTL:
            if has_err and self._tiers_error[2] > self._tiers_cache[2]:
                return 'error', {}, self._tiers_error[3]
            return 'ok', dict(self._tiers_cache[3]), ''
        if has_err:
            return 'error', {}, self._tiers_error[3]
        return 'stale', {}, ''

    def server_tiers_info(self):
        """Return (state, {hex_id: (TokenTier, ...)}, error_msg) for the active server and network.

        state is one of 'none', 'loading', 'ok', 'error', or 'stale'.
        """
        with self._tiers_lock:
            return self._server_tiers_info_locked(self.get_server())

    def server_discovery_snapshot(self):
        """Return an atomic locked snapshot:
        `(server, pub_seq, tiers_state, tiers_dict, tiers_err, err_pub_seq, status_good, status_pair)`.
        """
        with self._tiers_lock:
            server = self.get_server()
            pub_seq = self._tiers_published_req_seq
            state, tiers, err = self._server_tiers_info_locked(server)
            err_pub_seq = self._tiers_error_pub_seq if state == 'error' else None
            srv_s, good, status_pair = self._server_status
            if srv_s != server:
                good, status_pair = True, ('Ok', '')
            return server, pub_seq, state, tiers, err, err_pub_seq, good, status_pair

    def server_category_planning(self, hex_id, *, with_params=False):
        """Return `(state, plannable_tiers_dict_or_None, max_components)` for `hex_id`.

        When `with_params=True`, returns a 4-tuple adding `server_params`
        `(available_bch_tiers, component_feerate, min_excess_fee, max_excess_fee)` or `None`.
        """
        def _ret(st, tiers_d, max_c, srv_p=None):
            return (st, tiers_d, max_c, srv_p) if with_params else (st, tiers_d, max_c)

        with self._tiers_lock:
            server = self.get_server()
            if server is None:
                return _ret('none', None, MAX_COMPONENTS)
            key = (server, get_current_genesis_hash())
            now = self.clock()
            if (self._tiers_fetching is not None and self._tiers_fetching[1] == key
                    and self._tiers_fetching[2] >= self._tiers_published_req_seq):
                return _ret('loading', None, MAX_COMPONENTS)
            cache = self._tiers_cache if (self._tiers_cache is not None and self._tiers_cache[:2] == key) else None
            err = self._tiers_error if (self._tiers_error is not None and self._tiers_error[:2] == key) else None
            if cache is None or now - cache[2] > SERVER_TIERS_TTL:
                return _ret(('error' if err is not None else 'stale'), None, MAX_COMPONENTS)
            if err is not None and err[2] > cache[2]:
                return _ret('error', None, MAX_COMPONENTS)
            tiers_by_hex = dict(cache[3])
            params_key = cache[4] if len(cache) > 4 else None
        raw_tiers = tiers_by_hex.get(hex_id)
        if raw_tiers:
            tiers_dict = {t.quantum: t for t in raw_tiers}
        else:
            wildcard = tiers_by_hex.get(tt.WILDCARD_HEX)
            if not wildcard:
                return _ret('ok', {}, MAX_COMPONENTS)
            cat_b = category_bytes(hex_id)
            tiers_dict = {t.quantum: tt.materialize_token_tier(t, cat_b) for t in wildcard}
        max_comp = MAX_COMPONENTS
        server_params = None
        if params_key is not None and len(params_key) >= 4:
            num_comp, feerate, min_ef, max_ef = params_key[:4]
            max_comp = min(num_comp, MAX_COMPONENTS)
            tiers_dict = token_client.plannable_token_tiers(tiers_dict, min_ef, max_ef)
            if len(params_key) >= 5 and params_key[4]:
                server_params = (params_key[4], feerate, min_ef, max_ef)
        return _ret('ok', tiers_dict, max_comp, server_params)

    def _resolve_tor(self, host, err_cls, msg):
        if is_local_host(host):
            return None, None
        torhost = self.plugin.get_torhost()
        torport = self.plugin.get_torport()
        if torport is None:
            torport = self.plugin.scan_torport()
        if torport is None:
            raise err_cls(msg)
        return torhost, torport

    def fetch_server_tiers(self, force=False, on_done=None):
        """Start an anonymous background ServerHello query to discover supported categories and quanta."""
        with self._tiers_lock:
            server = self.get_server()
            if server is None:
                return False
            genesis = get_current_genesis_hash()
            key = (server, genesis)
            now = self.clock()
            if (self._tiers_fetching is not None and self._tiers_fetching[1] == key
                    and self._tiers_fetching[2] >= self._tiers_published_req_seq):
                if on_done is not None:
                    self._tiers_callbacks.append(on_done)
                return False
            if not force:
                if (self._tiers_cache is not None and self._tiers_cache[:2] == key
                        and now - self._tiers_cache[2] < SERVER_TIERS_TTL):
                    return False
                if (self._tiers_error is not None and self._tiers_error[:2] == key
                        and now - self._tiers_error[2] < SERVER_TIERS_ERROR_TTL):
                    return False
            self._tiers_fetch_seq += 1
            fetch_id = self._tiers_fetch_seq
            self._tiers_req_seq += 1
            req_seq = self._tiers_req_seq
            self._tiers_fetching = (fetch_id, key, req_seq)
            self._tiers_callbacks = [on_done] if on_done is not None else []

        host, port, ssl = server

        def worker():
            result = None
            params_key = None
            err_msg = None
            callbacks = []
            changed = False
            try:
                torhost, torport = self._resolve_tor(
                    host, FusionError, _("Tor proxy required to query remote CashTokenFusion server."))
                if torhost is not None and torport is not None and not is_tor_port(torhost, torport):
                    raise FusionError(f"Can't connect to Tor proxy at {torhost}:{torport}")
                fetched = token_client.fetch_server_tiers(host, port, ssl=ssl, tor_host=torhost, tor_port=torport,
                                                          with_params=True)
                if isinstance(fetched, tuple) and len(fetched) == 2 and isinstance(fetched[0], dict):
                    result, params_key = fetched
                else:
                    result = fetched
            except Exception as e:
                err_msg = str(e) or type(e).__name__
            finally:
                published_ver = None
                with self._tiers_lock:
                    if self._tiers_fetching == (fetch_id, key, req_seq):
                        self._tiers_fetching = None
                        callbacks, self._tiers_callbacks = self._tiers_callbacks, []
                        # Discard superseded discovery writes if a newer request (live greeting,
                        # replacement discovery, or server switch) already published.
                        if (req_seq >= self._tiers_published_req_seq
                                and self.get_server() == server
                                and get_current_genesis_hash() == genesis):
                            ts = self.clock()
                            if result is not None:
                                prev = self._tiers_cache
                                prev_params = prev[4] if (prev is not None and len(prev) > 4) else None
                                effective_params = params_key if params_key is not None else prev_params
                                if (prev is None or prev[:2] != key or prev[3] != result
                                        or (params_key is not None and prev_params != params_key)):
                                    self._tiers_version += 1
                                    changed = True
                                self._tiers_cache = (server, genesis, ts, result, effective_params)
                                self._tiers_error = None
                                self._tiers_error_pub_seq = None
                                self._tiers_published_req_seq = req_seq
                                self._server_status = (server, True, ('Ok', ''))
                                published_ver = self._tiers_version
                            elif err_msg is not None:
                                if force:
                                    self._tiers_cache = None
                                self._tiers_error = (server, genesis, ts, err_msg)
                                self._tiers_error_pub_seq = req_seq
                                self._tiers_published_req_seq = req_seq
                                # Clear any older connection error so the newer discovery failure is visible.
                                self._server_status = (server, True, ('Ok', ''))
                if changed:
                    self._prune_nothing_fits(published_ver)
                for cb in callbacks:
                    try:
                        cb()
                    except Exception:
                        pass

        thread = threading.Thread(name='TokenFusing-fetch_tiers', target=worker, daemon=True)
        try:
            thread.start()
        except Exception as e:
            err_msg = str(e) or type(e).__name__
            callbacks = []
            with self._tiers_lock:
                if self._tiers_fetching == (fetch_id, key, req_seq):
                    self._tiers_fetching = None
                    callbacks, self._tiers_callbacks = self._tiers_callbacks, []
                    if (req_seq >= self._tiers_published_req_seq
                            and self.get_server() == server
                            and get_current_genesis_hash() == genesis):
                        if force:
                            self._tiers_cache = None
                        self._tiers_error = (server, genesis, self.clock(), err_msg)
                        self._tiers_error_pub_seq = req_seq
                        self._tiers_published_req_seq = req_seq
                        self._server_status = (server, True, ('Ok', ''))
            for cb in callbacks:
                try:
                    cb()
                except Exception:
                    pass
            return False
        return True

    def server_tiers_published_seq(self):
        with self._tiers_lock:
            return self._tiers_published_req_seq

    def notify_server_status(self, good, status, server=None, req_seq=None):
        if not isinstance(status, (tuple, list)) or len(status) != 2:
            status = ('Ok' if good else 'Error', '')
        with self._tiers_lock:
            cur = self.get_server()
            if server is not None and server != cur:
                return
            if req_seq is None:
                self._tiers_req_seq += 1
                req_seq = self._tiers_req_seq
            elif req_seq < self._tiers_published_req_seq:
                return
            self._tiers_published_req_seq = req_seq
            self._server_status = (cur, bool(good), tuple(status))

    def add_wallet(self, wallet, password):
        with wallet.lock:
            wallet._token_fusions = weakref.WeakSet()
            wallet._cashfusion_token_tx_cache = {}
        if get_autofuse(wallet):
            try:
                self.enable_autofusing(wallet, password)
            except InvalidPassword:
                pass

    def remove_wallet(self, wallet):
        self.forget_password(wallet)
        with wallet.lock:
            for attr in ('_token_fusions', '_cashfusion_token_tx_cache', '_token_identities'):
                try:
                    delattr(wallet, attr)
                except AttributeError:
                    pass

    def live_fusions(self, wallet):
        with wallet.lock:
            return [fusion for fusion in getattr(wallet, '_token_fusions', ()) if fusion.is_alive()]

    def stop_fusions(self, reason, wallet=None, not_if_running=True, exclude_server=None, expected_server_seq=None):
        with self.plugin.lock:
            if expected_server_seq is not None:
                with self._tiers_lock:
                    if self._server_change_seq != expected_server_seq:
                        return
                    exclude_server = self.get_server()
            fusions = [fusion for fusion in self.plugin.fusions if isinstance(fusion, TokenFusion)]
        for fusion in fusions:
            if wallet is not None and fusion.target_wallet is not wallet:
                continue
            if (exclude_server is not None
                    and (getattr(fusion, 'server_host', None), getattr(fusion, 'server_port', None),
                         getattr(fusion, 'server_ssl', None)) == exclude_server):
                continue
            fusion.stop(reason, not_if_running=not_if_running)

    def enable_autofusing(self, wallet, password):
        if password is None and wallet.has_password():
            raise InvalidPassword()
        wallet.check_password(password)
        with wallet.lock:
            with self.plugin.lock:
                self._autofuse_gen[wallet] = self._autofuse_gen.get(wallet, 0) + 1
                self.autofusing_wallets[wallet] = password
            self.next_auto.pop(wallet, None)
            self._last_auto_sig.pop(wallet, None)
            wallet.storage.put(AUTOFUSE_KEY, True)

    def disable_autofusing(self, wallet):
        with wallet.lock:
            with self.plugin.lock:
                self._autofuse_gen[wallet] = self._autofuse_gen.get(wallet, 0) + 1
                self.autofusing_wallets.pop(wallet, None)
                to_stop = [f for f in self.plugin.fusions
                           if isinstance(f, TokenFusion) and f.target_wallet is wallet]
            wallet.storage.put(AUTOFUSE_KEY, False)
            live = [f for f in getattr(wallet, '_token_fusions', ()) if f.is_alive()]
        for fusion in to_stop:
            fusion.stop('CashTokenFusion autofusing disabled', not_if_running=True)
        return [f for f in live if f.status[0] == 'running']

    def forget_password(self, wallet):
        with self.plugin.lock:
            self._autofuse_gen[wallet] = self._autofuse_gen.get(wallet, 0) + 1
            self.autofusing_wallets.pop(wallet, None)

    def is_autofusing(self, wallet):
        with self.plugin.lock:
            return wallet in self.autofusing_wallets

    def wants_password(self, wallet):
        return get_autofuse(wallet) and not self.is_autofusing(wallet)

    def password_given(self, wallet, password):
        if self.wants_password(wallet):
            self.enable_autofusing(wallet, password)

    def password_refused(self, wallet):
        if self.wants_password(wallet):
            self.disable_autofusing(wallet)

    def new_password(self, wallet, password):
        with self.plugin.lock:
            if wallet not in self.autofusing_wallets:
                return
            snap_gen = self._autofuse_gen.get(wallet, 0)
        try:
            if password is None and wallet.has_password():
                raise InvalidPassword()
            wallet.check_password(password)
        except InvalidPassword:
            to_stop = []
            with wallet.lock:
                with self.plugin.lock:
                    if wallet not in self.autofusing_wallets or self._autofuse_gen.get(wallet, 0) != snap_gen:
                        return
                    self._autofuse_gen[wallet] = snap_gen + 1
                    self.autofusing_wallets.pop(wallet, None)
                    to_stop = [f for f in self.plugin.fusions
                               if isinstance(f, TokenFusion) and f.target_wallet is wallet]
                wallet.storage.put(AUTOFUSE_KEY, False)
            for fusion in to_stop:
                fusion.stop('CashTokenFusion autofusing disabled', not_if_running=True)
            return
        with wallet.lock:
            with self.plugin.lock:
                if wallet not in self.autofusing_wallets or self._autofuse_gen.get(wallet, 0) != snap_gen:
                    return
                self._autofuse_gen[wallet] = snap_gen + 1
                self.autofusing_wallets[wallet] = password

    def set_categories(self, wallet, hex_ids):
        dropped = set(get_categories(wallet))
        set_categories(wallet, hex_ids)
        dropped.difference_update(get_categories(wallet))
        for fusion in self.live_fusions(wallet):
            if category_hex(fusion.category) in dropped:
                fusion.stop('Token no longer chosen', not_if_running=True)

    def unfused_token_coins(self, wallet, category):
        return [coin for row in self.token_overview(wallet, category).values() for coin in row.unfused]

    def token_overview(self, wallet, category=None):
        """Collect balances, eligibility and blocked addresses in one pass over the wallet."""
        totals = {}
        with wallet.lock:
            if not hasattr(wallet, '_token_fusions'):
                return totals
            target = get_fuse_depth(wallet)
            for group, reasons in _token_groups(wallet, category):
                row = totals.setdefault(group[0]['token_data'].id_hex, TokenBalance())
                row.amount += sum(c['token_data'].amount for c in group)
                row.count += len(group)
                if reasons:
                    blocked_unfused = [
                        c for c in group
                        if c['height'] > 0 and not c['is_frozen_coin']
                        and c['address'] not in wallet.frozen_addresses
                        and not self.plugin.is_fuz_coin(wallet, c, require_depth=target - 1)
                    ]
                    if blocked_unfused:
                        row.blocked = True
                        row.blocked_reasons.update(reasons - {'frozen_address'})
                        row.blocked_coins.extend(c for c in blocked_unfused if self._coin_depth(wallet, c, target) == 0)
                    continue
                # Only spend a whole address at a single depth, even when one coin has reached the target.
                depths = {self._coin_depth(wallet, c, target) for c in group}
                if len(depths) > 1:
                    row.blocked = True
                    row.blocked_reasons.add('mixed_depth')
                    row.blocked_coins.extend(c for c in group if self._coin_depth(wallet, c, target) == 0)
                elif target not in depths:
                    row.unfused.extend(group)
        return totals

    def _record_nothing_fits(self, wallet, hex_id, unfused_ops, bch_ops=None, expected_tiers_ver=None,
                             reason='no_quantum'):
        with self._tiers_lock:
            tiers_ver = self._tiers_version
        if expected_tiers_ver is not None and expected_tiers_ver != tiers_ver:
            return
        prov_key = _wallet_provenance_key(wallet)
        with self._state_lock:
            self.nothing_fits.setdefault(wallet, {})[hex_id] = (
                self.clock() + NOTHING_FITS_INTERVAL,
                frozenset(unfused_ops),
                None if bch_ops is None else frozenset(bch_ops),
                tiers_ver,
                reason,
                prov_key,
            )

    def nothing_fits_reason(self, wallet, hex_id, unfused, bch_ops=None):
        """Return cached negative-eligibility reason ('no_quantum', 'need_bch', 'no_plan') or None."""
        with self._tiers_lock:
            tiers_ver = self._tiers_version
        with self._state_lock:
            known = self.nothing_fits.get(wallet, {}).get(hex_id)
        if known is None or self.clock() >= known[0]:
            return None
        if len(known) > 3 and known[3] != tiers_ver:
            return None
        if len(known) > 5 and known[5] != _wallet_provenance_key(wallet):
            return None
        if frozenset(unfused) != known[1]:
            return None
        if known[2] is not None:
            if bch_ops is None:
                token_addrs = {c['address'] for c in self.unfused_token_coins(wallet, category_bytes(hex_id))}
                bch_ops = (outpoints(c for _, coins in self.bch_buckets(wallet) for c in coins)
                           | outpoints(colocated_bch_coins(wallet, token_addrs)))
            if frozenset(bch_ops) != known[2]:
                return None
        return known[4] if len(known) > 4 else 'no_quantum'

    def fits_nothing(self, wallet, hex_id, unfused, bch_ops=None):
        return self.nothing_fits_reason(wallet, hex_id, unfused, bch_ops=bch_ops) is not None

    def _coin_depth(self, wallet, coin, max_depth):
        """Current fusion count (0..max_depth) of `coin` under `wallet.lock`."""
        if max_depth <= 0:
            return 0
        return min(max_depth, self.plugin.get_coin_fuz_count(wallet, coin, require_depth=max_depth - 1))

    @staticmethod
    def fusion_txids_for(wallet, coins):
        txids = {c['prevout_hash'] for c in coins if 'prevout_hash' in c}
        return {txid for txid in txids if _token_fusion_tx_info(wallet, txid) is not None}

    def _at_depth(self, wallet, coins, depth):
        # A shallower input would reset progress for every output in the round.
        return not depth or all(self.plugin.is_fuz_coin(wallet, c, require_depth=depth - 1) for c in coins)

    def _funding_groups(self, wallet, unfused):
        """Group token addresses by depth and collect mandatory companion BCH under wallet.lock."""
        target = get_fuse_depth(wallet)
        by_address = {}
        for c in unfused:
            by_address.setdefault(c['address'], []).append(c)
        colocated = {addr: [] for addr in by_address}
        for c in colocated_bch_coins(wallet, by_address):
            colocated[c['address']].append(c)
        by_depth = {}
        min_depth = target
        dusted_groups = []
        coloc_depth_groups = []
        for addr, group in by_address.items():
            # token_overview already checked that the whole group is at a single depth.
            depth = self._coin_depth(wallet, group[0], target)
            min_depth = min(min_depth, depth)
            seed = colocated[addr]
            if len(seed) > MAX_BCH_COINS:
                dusted_groups.append((depth, group))
                continue
            if not self._at_depth(wallet, seed, depth):
                coloc_depth_groups.append((depth, group))
                continue
            by_depth.setdefault(depth, []).append(group)
        return by_depth, colocated, min_depth, dusted_groups, coloc_depth_groups

    @staticmethod
    def _coin_pubkey(wallet, coin, pubkey_cache):
        addr = coin.get('address')
        if addr in pubkey_cache:
            return pubkey_cache[addr]
        pk = None
        get_pubkeys = getattr(wallet, 'get_public_keys', None)
        if addr is not None and get_pubkeys is not None:
            try:
                pks = get_pubkeys(addr)
                if pks:
                    pk = bytes.fromhex(pks[0])
            except Exception:
                pk = None
        if pk is None:
            tag = repr(addr).encode() if addr is not None else f"{coin['prevout_hash']}:{coin['prevout_n']}".encode()
            pk = b'\x02' + tt.sha256(tag)
        if addr is not None:
            pubkey_cache[addr] = pk
        return pk

    def _search_funded_bch_plan(self, wallet, cand_coins, colocated, max_bch, max_extra_dups, usable_depth,
                                avoid_txids, strict_txids, pick_bch_fn, try_plan_fn, pubkey_cache):
        """Find a funded BCH coin set satisfying `try_plan_fn` (or report `(empty, had_funded, pruned)`)."""
        bch_exh = []
        bch_picked = pick_bch_fn(usable_depth, bch_exh)
        if not bch_picked:
            return [], False, bool(bch_exh)
        if try_plan_fn is None or try_plan_fn(bch_picked):
            return bch_picked, True, False

        any_pruned = False
        coloc_ops = {(c['prevout_hash'], c['prevout_n']) for c in colocated}
        seed_val = sum(c['value'] for c in colocated)
        tried_sigs = {frozenset((c['prevout_hash'], c['prevout_n']) for c in bch_picked)}

        def _group_extra(coins):
            groups = []
            pos = {}
            for c in coins:
                if (c['prevout_hash'], c['prevout_n']) in coloc_ops:
                    continue
                a = c['address']
                if a not in pos:
                    pos[a] = len(groups)
                    groups.append([])
                groups[pos[a]].append(c)
            return groups

        def _try_with_prefixes(alt_bch):
            if not alt_bch:
                return None
            sig = frozenset((c['prevout_hash'], c['prevout_n']) for c in alt_bch)
            if sig not in tried_sigs:
                tried_sigs.add(sig)
                if try_plan_fn(alt_bch):
                    return alt_bch
            alt_extra = _group_extra(alt_bch)
            for m in range(1, len(alt_extra)):
                pref = colocated + [c for grp in alt_extra[:m] for c in grp]
                if sum(c['value'] for c in pref) >= bch_needed(m):
                    psig = frozenset((c['prevout_hash'], c['prevout_n']) for c in pref)
                    if psig not in tried_sigs:
                        tried_sigs.add(psig)
                        if try_plan_fn(pref):
                            return pref
            return None

        # 1) Try colocated alone (if sufficient) and shorter sufficient prefixes of bch_picked.
        if colocated and seed_val >= bch_needed(1):
            sig0 = frozenset((c['prevout_hash'], c['prevout_n']) for c in colocated)
            if sig0 not in tried_sigs:
                tried_sigs.add(sig0)
                if try_plan_fn(colocated):
                    return colocated, True, False
        hit = _try_with_prefixes(bch_picked)
        if hit is not None:
            return hit, True, False

        # 2) Collect structurally eligible buckets; try smallest sufficient independent singles first.
        seed_txids = {c['prevout_hash'] for c in colocated if 'prevout_hash' in c}
        alt_singles = []
        seed_sib_singles = []
        eligible_multi = []
        for _addr_b, cs in usable_depth:
            if len(colocated) + len(cs) > max_bch:
                continue
            if max_extra_dups is not None and max(0, len(cs) - 1) > max_extra_dups:
                continue
            b_txids = {c['prevout_hash'] for c in cs if 'prevout_hash' in c}
            if strict_txids and (b_txids & strict_txids):
                continue
            val_b = sum(c['value'] for c in cs)
            linked_b = bool(b_txids & avoid_txids)
            is_seed_sib = bool(seed_txids and (b_txids & seed_txids))
            if len(colocated) + len(cs) < max_bch:
                eligible_multi.append((val_b, len(cs), max(0, len(cs) - 1), cs))
            tot_v = seed_val + val_b
            if tot_v >= bch_needed(1):
                srow = (linked_b, tot_v, len(cs), cs)
                (seed_sib_singles if is_seed_sib else alt_singles).append(srow)

        alt_singles.sort(key=lambda r: (r[0], r[1], r[2]))
        if len(alt_singles) > 8:
            any_pruned = True
        for _lnk, _tv, _k, cs in alt_singles[:8]:
            cand_bch = colocated + list(cs)
            sig = frozenset((c['prevout_hash'], c['prevout_n']) for c in cand_bch)
            if sig not in tried_sigs:
                tried_sigs.add(sig)
                if try_plan_fn(cand_bch):
                    return cand_bch, True, False

        # 3) Bounded drop-one and smaller-than-max-bucket retries over independent buckets.
        extra_by_addr = _group_extra(bch_picked)
        if extra_by_addr:
            indep_usable = (
                [(a, cs) for a, cs in usable_depth
                 if not ({c['prevout_hash'] for c in cs if 'prevout_hash' in c} & seed_txids)]
                if seed_txids else usable_depth
            )
            extra_addrs = [grp[0]['address'] for grp in extra_by_addr if grp]
            if len(extra_addrs) > 4:
                any_pruned = True
            for drop_addr in extra_addrs[:4]:
                drop_usable = [(a, cs) for a, cs in indep_usable if a != drop_addr]
                if not drop_usable:
                    continue
                alt_exh = []
                alt_bch = pick_bch_fn(drop_usable, alt_exh)
                if alt_exh:
                    any_pruned = True
                hit = _try_with_prefixes(alt_bch)
                if hit is not None:
                    return hit, True, False

            cur_cap = max(sum(c['value'] for c in grp) for grp in extra_by_addr)
            for _step in range(2):
                smaller_usable = [(a, cs) for a, cs in indep_usable
                                  if sum(c['value'] for c in cs) < cur_cap]
                if not smaller_usable:
                    break
                alt_exh = []
                alt_bch = pick_bch_fn(smaller_usable, alt_exh)
                if alt_exh:
                    any_pruned = True
                if not alt_bch:
                    break
                hit = _try_with_prefixes(alt_bch)
                if hit is not None:
                    return hit, True, False
                alt_extra = _group_extra(alt_bch)
                if not alt_extra:
                    break
                next_cap = max(sum(c['value'] for c in grp) for grp in alt_extra)
                if next_cap >= cur_cap:
                    break
                cur_cap = next_cap
            else:
                if any(sum(c['value'] for c in cs) < cur_cap for _a, cs in indep_usable):
                    any_pruned = True

        # 4) Deferred fallback for single buckets sharing a tx with mandatory co-located BCH.
        seed_sib_singles.sort(key=lambda r: (r[0], r[1], r[2]))
        if len(seed_sib_singles) > 8:
            any_pruned = True
        for _lnk, _tv, _k, cs in seed_sib_singles[:8]:
            cand_bch = colocated + list(cs)
            sig = frozenset((c['prevout_hash'], c['prevout_n']) for c in cand_bch)
            if sig not in tried_sigs:
                tried_sigs.add(sig)
                if try_plan_fn(cand_bch):
                    return cand_bch, True, False

        # 5) Conservatively mark inconclusive whenever an unexamined >=2-bucket subset could still fund,
        # so neither chooser nor bch_funding_status can falsely cache 'no_plan'.
        rem_cap = max_bch - len(colocated)
        if not any_pruned and rem_cap >= 2 and len(eligible_multi) >= 2:
            if len(eligible_multi) == 2:
                (v1, k1, d1, cs1), (v2, k2, d2, cs2) = eligible_multi
                if (k1 + k2 <= rem_cap
                        and (max_extra_dups is None or d1 + d2 <= max_extra_dups)
                        and seed_val + v1 + v2 >= bch_needed(2)):
                    sig_pair = frozenset((c['prevout_hash'], c['prevout_n']) for c in (colocated + list(cs1) + list(cs2)))
                    if sig_pair not in tried_sigs:
                        any_pruned = True
            else:
                smallest_ks = sorted(r[1] for r in eligible_multi)[:2]
                smallest_ds = sorted(r[2] for r in eligible_multi)[:2]
                if (sum(smallest_ks) <= rem_cap
                        and (max_extra_dups is None or sum(smallest_ds) <= max_extra_dups)):
                    max_m = min(len(eligible_multi), rem_cap)
                    top_vals = sorted((r[0] for r in eligible_multi), reverse=True)[:max_m]
                    if seed_val + sum(top_vals) >= bch_needed(max_m):
                        any_pruned = True

        return [], True, any_pruned

    def bch_funding_status(self, wallet, unfused_coins, buckets=None, *,
                           token_tiers=None, max_components=MAX_COMPONENTS, server_params=None):
        """Return (can_fund, min_required_bch_depth, reason) for eligible token addresses.

        When `token_tiers` ({quantum: TokenTier}) is supplied, tier eligibility, group-size limits,
        component capacity, and BCH funding are evaluated jointly on the exact same candidate groups.
        When `server_params` (`(available_tiers, component_feerate, min_excess_fee, max_excess_fee)`)
        is also supplied, deterministic structural output-plan feasibility is checked before returning
        `True`. An inconclusive pruned upper bound or exhausted BCH search never returns a verified `True`.
        """
        with wallet.lock:
            if not unfused_coins or not hasattr(wallet, '_token_fusions'):
                return False, 0, 'need_bch'
            if buckets is None:
                buckets = self.bch_buckets(wallet)
            by_depth, colocated, min_depth, dusted_groups, coloc_depth_groups = self._funding_groups(
                wallet, unfused_coins)
            fusion_txids = self.fusion_txids_for(wallet, unfused_coins)
            had_eligible_group = False
            inconclusive_depth = None
            diags = []
            pubkey_cache = {}
            has_plan_params = (
                server_params is not None
                and token_tiers is not None
                and len(server_params) >= 4
                and bool(server_params[0])
            )

            def _eval_cand_funding(cand_group, depth, usable, seed, max_bch, max_extra_dups, avoid):
                nonlocal inconclusive_depth
                cat_b = cand_group[0]['token_data'].id
                if has_plan_params:
                    avail_bch_t, comp_fr, min_ef, max_ef = server_params[:4]
                    def _plan_ok(bch_cand):
                        all_c = cand_group + bch_cand
                        coins_d = {
                            (c['prevout_hash'], c['prevout_n']): (self._coin_pubkey(wallet, c, pubkey_cache), c['value'])
                            for c in all_c
                        }
                        tok_amts = {(c['prevout_hash'], c['prevout_n']): c['token_data'].amount for c in cand_group}
                        return token_client.is_token_coins_structurally_feasible(
                            cat_b, coins_d, tok_amts, token_tiers,
                            available_tiers=avail_bch_t,
                            num_components=max_components,
                            component_feerate=comp_fr,
                            min_excess_fee=min_ef,
                            max_excess_fee=max_ef,
                            practical=True,
                        )
                else:
                    _plan_ok = None

                def _run(s, mb, md):
                    return self._search_funded_bch_plan(
                        wallet, cand_group, s, mb, md, usable, avoid, avoid,
                        lambda su, exh: choose_bch_coins(
                            su, lambda _a: 0, None, max_coins=mb, seed_coins=s,
                            avoid_txids=avoid, strict_avoid=True, max_extra_dups=md, exhausted_out=exh),
                        _plan_ok, pubkey_cache,
                    )

                picked, had_funded, pruned = _run(seed, max_bch, max_extra_dups)
                # On depth-0 addresses, if atomic co-located BCH is unplannable (e.g. > max server tier),
                # fall back to leaving it untouched and funding from eligible external BCH.
                if not picked and depth == 0 and seed and had_funded:
                    lim0 = _group_funding_limits(cand_group, {}, token_tiers=token_tiers, max_components=max_components)
                    if lim0 is not None:
                        picked, _hf0, pruned0 = _run([], lim0[1], lim0[2])
                        pruned = pruned or pruned0
                if picked:
                    return True
                if pruned:
                    if inconclusive_depth is None:
                        inconclusive_depth = depth
                elif had_funded:
                    diags.append((depth, 'no_plan'))
                elif avoid and _can_fund_with_seed(usable, seed, max_coins=max_bch,
                                                   max_extra_dups=max_extra_dups):
                    diags.append((depth, 'need_unlinked_bch'))
                else:
                    diags.append((depth, 'need_bch'))
                return False

            for depth, group in dusted_groups:
                if _group_tier_eligible(group, token_tiers):
                    had_eligible_group = True
                    diags.append((depth, 'dusted'))
                elif _group_too_many_token_coins(group, token_tiers):
                    had_eligible_group = True
                    diags.append((depth, 'too_many_token_coins'))
            for depth, group in coloc_depth_groups:
                if _group_tier_eligible(group, token_tiers):
                    had_eligible_group = True
                    diags.append((depth, 'colocated_depth'))
                elif _group_too_many_token_coins(group, token_tiers):
                    had_eligible_group = True
                    diags.append((depth, 'too_many_token_coins'))
            for depth in sorted(by_depth):
                usable = self.bch_buckets(wallet, depth, buckets)
                groups = by_depth[depth]
                for group in groups:
                    rej = []
                    limits = _group_funding_limits(group, colocated, token_tiers=token_tiers,
                                                   max_components=max_components, reject_reason_out=rej)
                    if limits is None:
                        if 'dusted' in rej:
                            had_eligible_group = True
                            diags.append((depth, 'dusted'))
                        elif 'too_many_token_coins' in rej:
                            had_eligible_group = True
                            diags.append((depth, 'too_many_token_coins'))
                        continue
                    had_eligible_group = True
                    seed, max_bch, max_extra_dups = limits
                    avoid = fusion_txids.intersection(c['prevout_hash'] for c in group)
                    if _eval_cand_funding(group, depth, usable, seed, max_bch, max_extra_dups, avoid):
                        return True, depth, ''
                # Also check compatible 2-group combinations (each contributing 1 token coin of
                # the same category) whose combined co-located BCH can fund a round jointly.
                by_cat = {}
                for group in groups:
                    if len(group) == 1:
                        by_cat.setdefault(group[0]['token_data'].id, []).append(group)
                for cat_groups in by_cat.values():
                    if len(cat_groups) < 2:
                        continue
                    pairs, pruned = _compatible_two_group_pairs(
                        cat_groups, colocated, fusion_txids, usable, token_tiers=token_tiers)
                    for pair, avoid in pairs:
                        rej = []
                        limits = _group_funding_limits(pair, colocated, token_tiers=token_tiers,
                                                       max_components=max_components, reject_reason_out=rej)
                        if limits is None:
                            if 'dusted' in rej:
                                had_eligible_group = True
                                diags.append((depth, 'dusted'))
                            continue
                        had_eligible_group = True
                        seed, max_bch, max_extra_dups = limits
                        if _eval_cand_funding(pair, depth, usable, seed, max_bch, max_extra_dups, avoid):
                            return True, depth, ''
                    if pruned and _pruned_pair_upper_bound_possible(
                            cat_groups, colocated, usable, token_tiers=token_tiers, max_components=max_components):
                        had_eligible_group = True
                        if inconclusive_depth is None:
                            inconclusive_depth = depth
            if inconclusive_depth is not None:
                return False, inconclusive_depth, 'inconclusive'
            if token_tiers is not None and not had_eligible_group:
                return False, min_depth, 'no_quantum'
            if diags:
                reason_rank = {
                    'need_unlinked_bch': 0,
                    'need_bch': 1,
                    'colocated_depth': 2,
                    'dusted': 3,
                    'no_plan': 4,
                    'too_many_token_coins': 5,
                }
                diag_depth, diag_reason = min(diags, key=lambda d: (d[0], reason_rank[d[1]]))
                return False, diag_depth, diag_reason
            return False, min_depth, 'need_bch'

    @staticmethod
    def _practical_bch_cap(server_params, max_components=MAX_COMPONENTS):
        pos = [t for t in server_params[0] if t > 0] if (server_params and len(server_params) >= 4 and server_params[0]) else []
        if not pos:
            return 0, 0
        off = token_client.Protocol.MIN_OUTPUT + token_client.component_fee(34, server_params[1])
        return token_client.practical_max_plain_bch(pos, max(MIN_PLAIN_OUTPUTS, min(max_components, MAX_COMPONENTS) - 4), off), max(pos)

    @staticmethod
    def _plain_bch(wallet):
        if not hasattr(wallet, 'get_utxos'):
            return [], 0, []
        ids, tmp = identity_outpoints(wallet), getattr(wallet, 'frozen_coins_tmp', ())
        from .conf import Conf
        cb = bool(Conf(wallet).autofuse_coinbase) if hasattr(wallet, 'storage') else False
        unconf, tmp_v, conf = [], 0, []
        for c in wallet.get_utxos(mature=True, exclude_slp=True, exclude_tokens=True):
            if c['address'] in wallet.frozen_addresses or (c['prevout_hash'], c['prevout_n']) in ids or (c.get('coinbase') and not cb):
                continue
            if not c.get('is_frozen_coin'):
                (unconf if c.get('height', 0) <= 0 else conf).append(c)
            elif c.get('height', 0) > 0 and f"{c['prevout_hash']}:{c['prevout_n']}" in tmp:
                tmp_v += c['value']
        return unconf, tmp_v, conf

    @staticmethod
    def _pick_prep_tier(tiers_dict, amount):
        fit = {q: t for q, t in tiers_dict.items() if t.quantum <= amount <= t.quantum * tt.max_safe_units(t)}
        return fit[(token_client.choose_quanta([amount], fit) or sorted(fit))[0]] if fit else None

    def diagnose_category_issue(self, wallet, hex_id, unfused_coins, buckets=None, *,
                                token_tiers=None, max_components=MAX_COMPONENTS, server_params=None,
                                reason='', req_depth=0, _with_ctx=False):
        """Classify why `unfused_coins` cannot fuse; return `(kind, msg)` (or `(kind, msg, ctx)`)."""
        with wallet.lock:
            buckets = self.bch_buckets(wallet) if buckets is None else buckets
            cap, max_tier = self._practical_bch_cap(server_params, max_components)
            by_depth, colocated, _md, dusted_groups, _cd = self._funding_groups(wallet, unfused_coins)
            res = (reason or 'unknown', '', None)

            if reason == 'no_plan':
                elig = [(d, g, sum(c['value'] for c in colocated.get(g[0]['address'], ())))
                        for d, gs in by_depth.items() for g in gs if _group_tier_eligible(g, token_tiers)]
                ext = sorted((cs for _a, cs in self.bch_buckets(wallet, req_depth, buckets)
                              if sum(c['value'] for c in cs) >= bch_needed(1)), key=lambda cs: sum(c['value'] for c in cs))
                if cap and elig and all(v >= cap for _d, _g, v in elig):
                    d0 = next((g for d, g, _v in elig if d == 0), None)
                    res = ('colocated_bch_too_large', _(
                        "A {bch} coin shares the token address and is too large for this server's max BCH tier ({tier}). "
                        "Freeze that BCH coin in the Coins tab, or use Prepare coins."
                    ).format(bch=format_bch(min(v for _d, _g, v in elig)), tier=format_bch(max_tier)),
                        (d0, colocated.get(d0[0]['address'], ())) if d0 else None)
                elif cap and ext and sum(c['value'] for c in ext[0]) >= cap:
                    res = ('bch_too_large', _(
                        "Smallest companion BCH coin ({bch}) is too large for this server's max BCH tier ({tier}). "
                        "Use Prepare coins to split a {target} funding coin."
                    ).format(bch=format_bch(sum(c['value'] for c in ext[0])), tier=format_bch(max_tier),
                             target=format_bch(PREPARE_BCH_TARGET)), list(ext[0]) if req_depth == 0 else None)
                else:
                    res = ('no_plan', _("Selected coins do not fit any output plan offered by the server (try Prepare coins)."), None)
            elif reason == 'no_quantum' and token_tiers:
                ts = list(token_tiers.values())
                min_q, max_cap, target_d = min(t.quantum for t in ts), max(t.quantum * tt.max_safe_units(t) for t in ts), get_fuse_depth(wallet)
                bad, big, too_small = [], [], False
                for c in unfused_coins:
                    amt, sats, d0 = c['token_data'].amount, c['value'], self._coin_depth(wallet, c, target_d) == 0
                    if amt < min_q:
                        too_small = True
                    elif amt > max_cap:
                        big.append((d0, c))
                    else:
                        t_sel = self._pick_prep_tier(token_tiers, amt)
                        if t_sel and not any(t.min_input_value <= sats <= t.max_input_value for t in ts if t.quantum <= amt <= t.quantum * tt.max_safe_units(t)):
                            bad.append((d0, sats, t_sel, c))
                if bad:
                    _d0, sats, t0, _c = bad[0]
                    res = ('token_sats_out_of_range', _(
                        "Token coin carries {sats} sats, outside this server's {lo}-{hi} sat range. Use Prepare coins to normalize it to {out} sats."
                    ).format(sats=sats, lo=t0.min_input_value, hi=t0.max_input_value, out=t0.output_value), [c for d0, _s, _t, c in bad if d0][:5] or None)
                elif big:
                    big_d0 = [c for d0, c in big if d0]
                    res = ('token_amount_too_large', _("Token coin exceeds this server's largest quantum tier. Use Prepare coins to split it."),
                           [min(big_d0, key=lambda c: c['token_data'].amount)] if big_d0 else None)
                elif too_small:
                    res = ('token_amount_too_small', _("Remaining token coins are below this server's smallest quantum."), None)
            elif reason == 'need_bch' and req_depth == 0:
                unconf_c, tmp_frz, conf = self._plain_bch(wallet)
                if sum(c['value'] for c in conf) >= BCH_FOR_ONE_COIN + 2000:
                    res = ('need_bch_fragmented', _("Confirmed BCH is split across too many small coins (max {n} per round). Use Prepare coins to consolidate.").format(n=MAX_BCH_COINS), conf)
                elif tmp_frz >= BCH_AT_LEAST:
                    res = ('need_bch_frozen', _("Companion BCH coins are locked by an active plain BCH CashFusion round."), None)
                elif sum(c['value'] for c in unconf_c) >= BCH_AT_LEAST:
                    res = ('need_bch_unconfirmed', _("Waiting for companion BCH coins to confirm (1 confirmation required)."), unconf_c)
            elif reason == 'too_many_token_coins':
                res = ('too_many_token_coins', _("A token address holds more than {n} fungible token coins of this category; use Prepare coins to consolidate.").format(n=tt.MAX_OWN_TOKEN_INPUTS),
                       next((g for g in by_depth.get(0, ()) if len(g) > tt.MAX_OWN_TOKEN_INPUTS), None))
            elif reason == 'dusted':
                g = next((g for d, g in dusted_groups if d == 0 and _group_tier_eligible(g, token_tiers)), None)
                res = ('dusted', _("Token address has too many co-located BCH dust coins; freeze them or use Prepare coins."), ((g, colocated.get(g[0]['address'], ())) if g else None))
            return res if _with_ctx else res[:2]

    def plan_coin_preparation(self, wallet, categories=None, *, include_optional=False):
        """Return a `CoinPrepPlan` for reshaping incompatible (or optionally high-tier) coins, or `None`."""
        if not (can_fuse_from(wallet) and can_fuse_to(wallet)) or self.server_tiers_info()[0] != 'ok':
            return None
        with wallet.lock:
            wanted = list(get_categories(wallet) if categories is None else categories) if hasattr(wallet, '_token_fusions') else []
            if not wanted:
                return None
            overview, buckets = self.token_overview(wallet), self.bch_buckets(wallet)
            ext_bch = sorted((c for _a, cs in buckets for c in cs), key=lambda c: c['value'])
            cfg = getattr(self.plugin, 'config', None)
            allow_u = not (cfg is not None and cfg.get('confirmed_only', False))
            shape_kind = {'token_sats_out_of_range': 'normalize_tokens', 'too_many_token_coins': 'consolidate_tokens', 'token_amount_too_large': 'split_tokens'}
            bch_outs_for = lambda avail: [PREPARE_BCH_TARGET] * (2 if avail >= 2 * PREPARE_BCH_TARGET + 2000 else 1)

            def _plan(kind, title, summary, inputs, tok_outs=(), bch_outs=(), required=True):
                sig = (kind, tuple(sorted((c['prevout_hash'], c['prevout_n']) for c in inputs)),
                       tuple((td.id_hex, td.amount, s) for td, s in tok_outs), tuple(bch_outs))
                return CoinPrepPlan(kind, required, sig, title, summary, list(inputs), list(tok_outs), list(bch_outs))

            def _split_bch(src, kind, summary, required=True, title=None):
                return _plan(kind, title or _("Prepare BCH funding coins for CashTokenFusion"),
                             summary, src, bch_outs=bch_outs_for(sum(c['value'] for c in src)), required=required)

            def _token_plan(kind, tok_name, summary, tok_in, cat_tiers, cap, coloc=(), required=True):
                tiers_g = [self._pick_prep_tier(cat_tiers, c['token_data'].amount) for c in tok_in]
                if len(tok_in) <= tt.MAX_OWN_TOKEN_INPUTS and all(tiers_g):
                    tok_outs = [(c['token_data'], t.output_value) for c, t in zip(tok_in, tiers_g)]
                else:
                    tot, ts = sum(c['token_data'].amount for c in tok_in), list(cat_tiers.values())
                    if tot < min(t.quantum for t in ts):
                        return None
                    max_t = max(ts, key=lambda t: t.quantum * tt.max_safe_units(t))
                    max_c, t_sel = max_t.quantum * tt.max_safe_units(max_t), self._pick_prep_tier(cat_tiers, tot) or max_t
                    n = min(-(-tot // max_c), 16)
                    chunks = [max_c] * (n - 1) + [tot - max_c * (n - 1)] if n * max_c < tot else [tot // n + (i < tot % n) for i in range(n)]
                    tok_outs = [(tt.fungible(tok_in[0]['token_data'].id, ch), t_sel.output_value) for ch in chunks]
                inputs, bch_outs = list(tok_in), []
                need = max(0, sum(s for _td, s in tok_outs) + 230 * (len(inputs) + len(tok_outs) + 2) + 800 - sum(c['value'] for c in inputs))
                if need > 0:
                    excl = {c['address'] for c in inputs}
                    cands = [c for c in ext_bch if c['address'] not in excl and c['value'] >= need]
                    if not cands and allow_u:
                        cands = sorted((c for c in self._plain_bch(wallet)[0] if c['address'] not in excl and c['value'] >= need), key=lambda c: c['value'])
                    fee_c = next((c for c in cands if cap and c['value'] < cap), cands[0]) if cands else None
                    coloc_val = sum(c['value'] for c in coloc)
                    if fee_c is not None:
                        inputs.append(fee_c)
                        if coloc and cap and fee_c['value'] >= max(cap, 2 * PREPARE_BCH_TARGET + need + 1000):
                            bch_outs = [PREPARE_BCH_TARGET, PREPARE_BCH_TARGET]
                    elif coloc and coloc_val >= need + PREPARE_BCH_TARGET + 1000:
                        inputs.extend(coloc[:MAX_BCH_COINS])
                        bch_outs = bch_outs_for(coloc_val - need)
                    else:
                        return None
                return _plan(kind, _("Prepare {tok} for CashTokenFusion").format(tok=tok_name), summary, inputs, tok_outs, bch_outs, required=required)

            has_any_ready, opt_plan = False, None
            for hex_id in wanted:
                row = overview.get(hex_id)
                if not row or not (row.unfused or row.blocked_coins or (row.count and allow_u and include_optional)):
                    continue
                st_c, cat_tiers, cat_mc, cat_sp = self.server_category_planning(hex_id, with_params=True)
                if st_c != 'ok' or not cat_tiers:
                    continue
                cap, max_tier = self._practical_bch_cap(cat_sp, cat_mc)
                tok_name, kind, ctx, plan = token_client.resolve_token_name(self.plugin, wallet, category_bytes(hex_id)), None, None, None

                if row.unfused:
                    can_fund, req_depth, reason = self.bch_funding_status(
                        wallet, row.unfused, buckets=buckets, token_tiers=cat_tiers, max_components=cat_mc, server_params=cat_sp)
                    if can_fund:
                        has_any_ready = True
                        continue
                    if reason != 'inconclusive':
                        kind, _msg, ctx = self.diagnose_category_issue(
                            wallet, hex_id, row.unfused, buckets, token_tiers=cat_tiers, max_components=cat_mc,
                            server_params=cat_sp, reason=reason, req_depth=req_depth, _with_ctx=True)

                if ctx and kind in ('colocated_bch_too_large', 'dusted'):
                    tok_in, coloc = ctx
                    msg = _("Move {n} {tok} coin(s) off a shared address to fresh address(es).").format(n=len(tok_in), tok=tok_name)
                    if kind == 'colocated_bch_too_large' and coloc:
                        msg += '\n\n' + _("No-fee alternative: right-click the {bch} coin in the Coins tab and choose Freeze Coin.").format(bch=format_bch(sum(c['value'] for c in coloc)))
                    plan = _token_plan('separate_colocated', tok_name, msg, tok_in, cat_tiers, cap, coloc)
                elif ctx and kind in shape_kind:
                    plan = _token_plan(shape_kind[kind], tok_name, _("Reshape {n} {tok} coin(s) on fresh address(es) to fit this CashTokenFusion server.").format(n=len(ctx), tok=tok_name), ctx, cat_tiers, cap)
                elif ctx and (kind == 'bch_too_large' or (kind == 'need_bch_unconfirmed' and allow_u and include_optional and cap)):
                    is_u = (kind == 'need_bch_unconfirmed')
                    src = ([min((c for c in ctx if c['value'] >= cap), key=lambda c: c['value'])]
                           if (is_u and any(c['value'] >= cap for c in ctx) and not any(bch_needed(1) <= c['value'] < cap for c in ctx))
                           else ([] if is_u else ctx))
                    if src:
                        plan = _split_bch(src, 'split_bch', _("Split {target} funding coins from your {src} coin (max tier {tier}). Token coins are not touched.").format(
                            target=format_bch(PREPARE_BCH_TARGET), src=format_bch(sum(c['value'] for c in src)), tier=format_bch(max_tier)), required=not is_u)
                elif ctx and kind == 'need_bch_fragmented':
                    picked_c, acc = [], 0
                    for c in sorted(ctx, key=lambda x: -x['value'])[:40]:
                        picked_c.append(c)
                        acc += c['value']
                        if acc >= PREPARE_BCH_TARGET + 160 * len(picked_c) + 1120:
                            break
                    est_fee = 160 * len(picked_c) + 120
                    if acc >= BCH_FOR_ONE_COIN + est_fee:
                        plan = _plan('consolidate_bch', _("Consolidate BCH funding coin for CashTokenFusion"),
                                     _("Consolidate {n} small plain-BCH coins ({tot}) into a funding coin. Token coins are not touched.").format(n=len(picked_c), tot=format_bch(acc)),
                                     picked_c, bch_outs=[PREPARE_BCH_TARGET] if acc >= PREPARE_BCH_TARGET + est_fee + 1000 else [])
                elif not ctx and row.blocked_coins:
                    req = row.blocked_reasons != {'unconfirmed_colocated'}
                    if req or include_optional:
                        addr0 = row.blocked_coins[0]['address']
                        tok_in = [c for c in row.blocked_coins if c['address'] == addr0]
                        plan = _token_plan('separate_blocked', tok_name, _("Move {n} {tok} coin(s) off a blocked address to fresh address(es).").format(n=len(tok_in), tok=tok_name),
                                           tok_in, cat_tiers, cap, colocated_bch_coins(wallet, {addr0}), required=req)
                if plan is None and not ctx and not row.unfused and allow_u and include_optional and hasattr(wallet, 'get_utxos'):
                    ids, cat_b = identity_outpoints(wallet), category_bytes(hex_id)
                    u_toks = [c for c in wallet.get_utxos(exclude_frozen=True, tokens_only=True)
                              if c.get('height', 0) <= 0 and is_fungible_only(c, cat_b) and (c['prevout_hash'], c['prevout_n']) not in ids]
                    uk, _um, uctx = (self.diagnose_category_issue(wallet, hex_id, u_toks, buckets, token_tiers=cat_tiers, max_components=cat_mc, server_params=cat_sp, reason='no_quantum', _with_ctx=True)
                                     if u_toks else ('', '', None))
                    if uctx and uk in shape_kind:
                        plan = _token_plan(shape_kind[uk], tok_name, _("Reshape {n} unconfirmed {tok} coin(s) so they are ready once confirmed.").format(n=len(uctx), tok=tok_name), uctx, cat_tiers, cap, required=False)

                if plan is not None:
                    if plan.required:
                        return plan
                    opt_plan = opt_plan or plan

            if include_optional and opt_plan is not None:
                return opt_plan
            if include_optional and has_any_ready:
                usable0 = self.bch_buckets(wallet, 0, buckets)
                if not (any(bch_needed(1) <= sum(c['value'] for c in cs) <= PREPARE_BCH_OPTIMIZE_THRESHOLD for _a, cs in usable0)
                        or _can_fund_with_seed([(a, cs) for a, cs in usable0 if sum(c['value'] for c in cs) <= BCH_MAX], ())):
                    high_b = sorted((cs for _a, cs in usable0 if sum(c['value'] for c in cs) > PREPARE_BCH_OPTIMIZE_THRESHOLD), key=lambda cs: sum(c['value'] for c in cs))
                    if high_b:
                        return _split_bch(
                            list(high_b[0]), 'optimize_bch',
                            _("You are already set to fuse with your {src} coin. Optionally split out {target} funding coins to increase your chances of matching players in the most active lower BCH tiers. Token coins are not touched.").format(
                                target=format_bch(PREPARE_BCH_TARGET), src=format_bch(sum(c['value'] for c in high_b[0]))),
                            required=False, title=_("Optional: improve CashTokenFusion BCH pool matching"))
            return None

    def bch_buckets(self, wallet, min_depth=0, buckets=None):
        """Reuse a selection made under the same wallet lock across depths and candidate groups."""
        from .plugin import select_coins
        with wallet.lock:
            if buckets is None:
                buckets = select_coins(wallet)[0]
            if not min_depth:
                return buckets
            return [(a, cs) for a, cs in buckets if self._at_depth(wallet, cs, min_depth)]

    def bch_coins(self, wallet, max_coins=MAX_BCH_COINS, seed_coins=(), avoid_txids=(), min_depth=0,
                  strict_avoid=False, buckets=None, max_extra_dups=None, exhausted_out=None):
        with wallet.lock:
            req_depth = max(min_depth, get_fuse_depth(wallet) - 1)
            usable = self.bch_buckets(wallet, min_depth, buckets)

            def fuse_rank(address):
                if req_depth > 0 and self.plugin.is_fuz_address(wallet, address, require_depth=req_depth - 1):
                    return 2
                return 1 if self.plugin.is_fuz_address(wallet, address) else 0

            return choose_bch_coins(usable, fuse_rank, self._rng(), max_coins=max_coins, seed_coins=seed_coins,
                                    avoid_txids=avoid_txids, strict_avoid=strict_avoid,
                                    max_extra_dups=max_extra_dups, exhausted_out=exhausted_out)

    def chooser(self, wallet, password, category, selected_state=None, *, is_auto=False):
        def choose(fusion, token_tiers):
            with wallet.lock:
                if not hasattr(wallet, '_token_fusions'):
                    raise FusionError('the wallet was closed')
                if is_auto:
                    with self.plugin.lock:
                        if wallet not in self.autofusing_wallets:
                            raise FusionError('CashTokenFusion autofusing disabled')
                        active_password = self.autofusing_wallets[wallet]
                else:
                    active_password = password
                start_prov_key = _wallet_provenance_key(wallet)
                unfused = self.unfused_token_coins(wallet, category)
                fusion_txids = self.fusion_txids_for(wallet, unfused)
                max_components = min(getattr(fusion, 'num_components', MAX_COMPONENTS), MAX_COMPONENTS)
                by_depth, coloc_by_addr, _, dusted_groups, coloc_depth_groups = self._funding_groups(wallet, unfused)
                blocked = bool(dusted_groups or coloc_depth_groups)
                coloc_counts = {addr: len(seed) for addr, seed in coloc_by_addr.items()}
                buckets = self.bch_buckets(wallet)
                bch_ops_all = (outpoints(c for _, cs in buckets for c in cs)
                               | outpoints(c for cs in coloc_by_addr.values() for c in cs))
                # Apply the same mandatory fee-fuzz cap filter as allocate_outputs() BEFORE selecting
                # token combinations so fee-ineligible tiers cannot bias candidate selection or poison
                # the category-wide nothing_fits cache.
                min_ef = getattr(fusion, 'min_excess_fee', None)
                max_ef = getattr(fusion, 'max_excess_fee', None)
                eff_tiers = (token_client.plannable_token_tiers(token_tiers, min_ef, max_ef)
                             if (min_ef is not None and max_ef is not None) else token_tiers)
                avail_bch_tiers = getattr(fusion, 'available_tiers', None)
                comp_feerate = getattr(fusion, 'component_feerate', None)
                can_check_plan = (bool(avail_bch_tiers) and comp_feerate is not None
                                  and min_ef is not None and max_ef is not None)
                pubkey_cache = {}
                had_bch_funded = False
                had_fitting_tokens = False
                had_bch_coloc_reject = (
                    any(_group_tier_eligible(g, eff_tiers) for _d, g in dusted_groups)
                    or any(_group_tier_eligible(g, eff_tiers) for _d, g in coloc_depth_groups)
                )
                had_too_many_token_coins = (
                    any(_group_too_many_token_coins(g, eff_tiers) for gs in by_depth.values() for g in gs)
                    or any(_group_too_many_token_coins(g, eff_tiers) for _d, g in dusted_groups)
                    or any(_group_too_many_token_coins(g, eff_tiers) for _d, g in coloc_depth_groups)
                )
                had_stochastic_plan_miss = False
                accepted_preplan = None
                any_pruned = False
                any_depth_pruned = False

                def _try_plan_bch(cand_coins, bch_cand, plan_rng):
                    nonlocal had_stochastic_plan_miss, accepted_preplan
                    if not can_check_plan:
                        return True
                    all_cand = cand_coins + bch_cand
                    coins_dict = {
                        (c['prevout_hash'], c['prevout_n']): (self._coin_pubkey(wallet, c, pubkey_cache), c['value'])
                        for c in all_cand
                    }
                    tok_amts = {(c['prevout_hash'], c['prevout_n']): c['token_data'].amount
                                for c in cand_coins}
                    plans, p_quanta, p_tiers, feasible = token_client.plan_token_coins(
                        category, coins_dict, tok_amts, eff_tiers,
                        available_tiers=avail_bch_tiers,
                        num_components=max_components,
                        component_feerate=comp_feerate,
                        min_excess_fee=min_ef,
                        max_excess_fee=max_ef,
                        rng=plan_rng,
                    )
                    if plans:
                        p_key = (
                            category,
                            frozenset((op, (len(pk), sats)) for op, (pk, sats) in coins_dict.items()),
                            frozenset(tok_amts.items()),
                            tuple((q, t.SerializeToString()) for q, t in sorted(eff_tiers.items())),
                            tuple(sorted(avail_bch_tiers)),
                            max_components,
                            comp_feerate,
                            min_ef,
                            max_ef,
                        )
                        accepted_preplan = (p_key, plans, p_quanta, p_tiers)
                        return True
                    if feasible and token_client.is_token_coins_structurally_feasible(
                        category, coins_dict, tok_amts, eff_tiers,
                        available_tiers=avail_bch_tiers,
                        num_components=max_components,
                        component_feerate=comp_feerate,
                        min_excess_fee=min_ef,
                        max_excess_fee=max_ef,
                        practical=True,
                    ):
                        had_stochastic_plan_miss = True
                    return False

                def fund_cand(cand_coins, depth, plan_rng, *, skip_coloc=False):
                    nonlocal had_bch_funded, had_fitting_tokens, had_bch_coloc_reject
                    nonlocal had_too_many_token_coins, any_pruned
                    rej = []
                    limits = _group_funding_limits(
                        cand_coins, {} if skip_coloc else coloc_by_addr, token_tiers=eff_tiers,
                        max_components=max_components, reject_reason_out=rej)
                    if limits is None:
                        if 'dusted' in rej:
                            had_bch_coloc_reject = True
                        elif 'too_many_token_coins' in rej:
                            had_too_many_token_coins = True
                        return []
                    had_fitting_tokens = True
                    colocated, max_bch, max_extra_dups = limits
                    avoid_txids = {c['prevout_hash'] for c in cand_coins if 'prevout_hash' in c}
                    strict_txids = avoid_txids & fusion_txids
                    usable_depth = self.bch_buckets(wallet, depth, buckets)

                    def _pick(sub_usable, exh):
                        return self.bch_coins(
                            wallet, max_coins=max_bch, seed_coins=colocated,
                            avoid_txids=strict_txids or avoid_txids, min_depth=depth,
                            strict_avoid=bool(strict_txids), buckets=sub_usable,
                            max_extra_dups=max_extra_dups, exhausted_out=exh,
                        )

                    picked, cand_funded, cand_pruned = self._search_funded_bch_plan(
                        wallet, cand_coins, colocated, max_bch, max_extra_dups, usable_depth,
                        avoid_txids, strict_txids, _pick,
                        (lambda bch_c: _try_plan_bch(cand_coins, bch_c, plan_rng)) if can_check_plan else None,
                        pubkey_cache,
                    )
                    if cand_funded:
                        had_bch_funded = True
                    if cand_pruned:
                        any_pruned = True
                    return picked

                chosen = []
                chosen_depth = 0
                skipped_coloc = ()
                tiers_ver_snap = getattr(fusion, '_tiers_ver_at_greet', None)
                if tiers_ver_snap is None:
                    tiers_ver_snap = self.tiers_version()
                for depth in sorted(by_depth):
                    rng = self._rng()
                    coins = [c for group in by_depth[depth] for c in group]
                    cand = choose_token_coins(coins, eff_tiers, rng,
                                              no_cluster_txids=fusion_txids, coloc_counts=coloc_counts,
                                              max_coloc=MAX_BCH_COINS)
                    if cand:
                        bch_coins = fund_cand(cand, depth, rng)
                        if bch_coins:
                            chosen = cand
                            chosen_depth = depth
                            break
                    # Even when choose_token_coins() returned [] (e.g. a coin above the preferred band
                    # but within max_safe_units), or when combined BCH failed strict_avoid/output planning,
                    # fall back to single-address token groups and compatible 2-group pairs at this depth.
                    addr_groups = [g for g in by_depth[depth] if len(g) <= tt.MAX_OWN_TOKEN_INPUTS]
                    rng.shuffle(addr_groups)
                    for group in addr_groups:
                        bch_coins = fund_cand(group, depth, rng)
                        if bch_coins:
                            chosen = group
                            chosen_depth = depth
                            break
                    if chosen:
                        break
                    pairs = []
                    single_groups = [g for g in by_depth[depth] if len(g) == 1]
                    if len(single_groups) >= 2:
                        usable_depth = self.bch_buckets(wallet, depth, buckets)
                        pair_rows, pruned = _compatible_two_group_pairs(
                            single_groups, coloc_by_addr, fusion_txids, usable_depth, token_tiers=eff_tiers)
                        if pruned:
                            any_depth_pruned = True
                            if _pruned_pair_upper_bound_possible(
                                    single_groups, coloc_by_addr, usable_depth,
                                    token_tiers=eff_tiers, max_components=max_components):
                                any_pruned = True
                        pairs = [
                            pair for pair, _avoid in pair_rows
                            if len(coloc_by_addr[pair[0]['address']]) + len(coloc_by_addr[pair[1]['address']]) <= MAX_BCH_COINS
                        ]
                        rng.shuffle(pairs)
                        for pair in pairs:
                            bch_coins = fund_cand(pair, depth, rng)
                            if bch_coins:
                                chosen = pair
                                chosen_depth = depth
                                break
                    if chosen:
                        break
                    # Depth-0 fallback: if unplannable co-located plain BCH prevented every atomic attempt,
                    # retry leaving pre-existing co-located plain BCH untouched and funding from external BCH.
                    if depth == 0 and had_bch_funded:
                        for cand_fb in addr_groups + pairs:
                            coloc_c = [c for a in {x['address'] for x in cand_fb} for c in coloc_by_addr.get(a, ())]
                            if not coloc_c:
                                continue
                            bch_coins = fund_cand(cand_fb, 0, rng, skip_coloc=True)
                            if bch_coins:
                                chosen = cand_fb
                                chosen_depth = 0
                                skipped_coloc = coloc_c
                                break
                        if chosen:
                            break
                if not chosen:
                    def _diag(r):
                        srv_p = (avail_bch_tiers, comp_feerate, min_ef, max_ef) if can_check_plan else None
                        return self.diagnose_category_issue(
                            wallet, category_hex(category), unfused, buckets=buckets,
                            token_tiers=eff_tiers, max_components=max_components, server_params=srv_p, reason=r)
                    if not had_fitting_tokens:
                        if not any_pruned:
                            nf_reason = ('need_bch' if had_bch_coloc_reject
                                         else ('too_many_token_coins' if had_too_many_token_coins else 'no_quantum'))
                            self._record_nothing_fits(
                                wallet, category_hex(category), outpoints(unfused),
                                bch_ops_all if had_bch_coloc_reject else None,
                                expected_tiers_ver=tiers_ver_snap,
                                reason=nf_reason,
                            )
                        if not token_tiers:
                            return
                        if had_bch_coloc_reject:
                            raise FusionError('not enough BCH coins to go with the tokens')
                        if had_too_many_token_coins:
                            raise FusionError('token address has too many fungible token coins to fuse in one round')
                        kind_q, msg_q = _diag('no_quantum')
                        if kind_q == 'token_sats_out_of_range':
                            raise FusionError(f'no token coin fits ({msg_q})')
                        raise FusionError('no token coin fits any CashTokenFusion quantum offered by the server')
                    if (not any_pruned and not had_stochastic_plan_miss
                            and not (had_bch_funded and any_depth_pruned)):
                        self._record_nothing_fits(
                            wallet, category_hex(category), outpoints(unfused), bch_ops_all,
                            expected_tiers_ver=tiers_ver_snap,
                            reason='no_plan' if had_bch_funded else 'need_bch',
                        )
                    if had_bch_funded:
                        kind_p, msg_p = _diag('no_plan')
                        if hasattr(fusion, 'print_error'):
                            fusion.print_error(f'CashTokenFusion planning failed ({kind_p}): {msg_p}')
                        raise FusionError(f'No outputs available for this CashTokenFusion round ({msg_p})')
                    raise FusionError('not enough BCH coins to go with the tokens')
                cur_prov_key = _wallet_provenance_key(wallet)
                if cur_prov_key != start_prov_key or chosen_depth >= get_fuse_depth(wallet):
                    raise FusionError('wallet state or target fusion depth changed during coin selection')
                if selected_state is not None:
                    # Only allow category-wide negative caching from on_no_plan when no other
                    # tier-eligible token address group could remain unexamined.
                    fitting_groups = sum(
                        1 for gs in by_depth.values() for g in gs
                        if len(g) <= tt.MAX_OWN_TOKEN_INPUTS
                        and any(
                            all(tt.is_token_tier_coin(c['token_data'], c['value'], tier) for c in g)
                            and 1 <= sum(c['token_data'].amount // q for c in g) <= tt.max_safe_units(tier)
                            for q, tier in eff_tiers.items()
                        )
                    )
                    selected_state['exhaustive'] = (fitting_groups <= 1)
                    selected_state['unfused'] = outpoints(unfused)
                    selected_state['bch'] = bch_ops_all
                    selected_state['tiers_ver'] = tiers_ver_snap
                chosen_tok_addrs = frozenset(c['address'] for c in chosen if c.get('address') is not None)
                chosen_bch_addrs = frozenset(c['address'] for c in bch_coins if c.get('address') is not None) - chosen_tok_addrs
                fusion._preplanned_allocation = accepted_preplan
                fusion._selection_provenance = {
                    'wallet': wallet,
                    'prov_key': start_prov_key,
                    'token_depth': chosen_depth,
                    'token_ops': frozenset((c['prevout_hash'], c['prevout_n']) for c in chosen),
                    'bch_ops': frozenset((c['prevout_hash'], c['prevout_n']) for c in bch_coins),
                    'bch_addrs': chosen_bch_addrs,
                    'all_addrs': chosen_tok_addrs | chosen_bch_addrs,
                    'allowed_coloc_bch': frozenset(f"{c['prevout_hash']}:{c['prevout_n']}" for c in skipped_coloc),
                    'token_fusing': self,
                }
                fusion.add_coins_from_wallet(wallet, active_password, chosen + bch_coins)
        return choose

    def start_fusion(self, wallet, password, category, inactive_timeout=None, *,
                     auto_gen=None, expected_server=None):
        assert can_fuse_from(wallet)
        assert can_fuse_to(wallet)
        plugin = self.plugin
        server = self.get_server()
        if server is None:
            raise RuntimeError(_("no CashTokenFusion server is set"))
        if expected_server is not None and server != expected_server:
            raise RuntimeError(_("CashTokenFusion server changed"))
        host, port, ssl = server
        # Resolve Tor proxy BEFORE acquiring wallet.lock so blocking port probes never freeze the GUI.
        torhost, torport = self._resolve_tor(
            host, RuntimeError, _("Invalid Tor proxy or no Tor proxy found"))
        with wallet.lock:
            if not hasattr(wallet, '_token_fusions'):
                raise RuntimeError(_("this wallet is not open for fusing"))
            if self.live_fusions(wallet):
                raise RuntimeError(_("this wallet already has an active CashTokenFusion round"))
            selected_state = {'unfused': None, 'bch': None, 'tiers_ver': None, 'exhaustive': False}
            hex_id = category_hex(category)

            def on_no_plan():
                if selected_state['unfused'] is not None and selected_state['exhaustive']:
                    self._record_nothing_fits(wallet, hex_id, selected_state['unfused'], selected_state['bch'],
                                              expected_tiers_ver=selected_state['tiers_ver'], reason='no_plan')

            fusion = TokenFusion(plugin, wallet, host, port, ssl, torhost, torport, category,
                                 chooser=self.chooser(wallet, password, category, selected_state=selected_state,
                                                      is_auto=(auto_gen is not None)),
                                 on_no_plan=on_no_plan)
            with plugin.lock:
                with self._tiers_lock:
                    if self.get_server() != server:
                        raise RuntimeError(_("CashTokenFusion server changed"))
                if auto_gen is not None:
                    if (wallet not in self.autofusing_wallets
                            or self._autofuse_gen.get(wallet) != auto_gen
                            or hex_id not in get_categories(wallet)):
                        raise RuntimeError(_("CashTokenFusion autofusing disabled or settings changed"))
                fusion.start(inactive_timeout=inactive_timeout)
                plugin.fusions[fusion] = time.time()
            wallet._fusions.add(fusion)
            wallet._token_fusions.add(fusion)
        return fusion

    def run(self, inactive_timeout=TOKEN_INACTIVE_TIMEOUT, recent_tor_limits=(30, 50)):
        server = self.get_server()
        if server is None:
            return
        lower, upper = recent_tor_limits
        recent = limiter.count
        if recent > upper:
            self.stop_fusions('Tor cooldown')
        if recent > lower:
            return
        with self.plugin.lock:
            wallets = [(w, pw, self._autofuse_gen.get(w, 0)) for w, pw in self.autofusing_wallets.items()]
        now = self.clock()
        prep_prompts = []
        for wallet, password, auto_gen in wallets:
            network = wallet.network
            if not (network and network.is_connected() and wallet.up_to_date):
                continue
            chosen_hex_id = None
            chosen_sig = None
            with wallet.lock:
                if not hasattr(wallet, '_token_fusions') or self.live_fusions(wallet):
                    continue
                not_before = self.next_auto.setdefault(wallet, {})
                last_sigs = self._last_auto_sig.setdefault(wallet, {})
                overview = self.token_overview(wallet)
                selected_cats = [h for h in get_categories(wallet) if h in overview and (overview[h].unfused or overview[h].blocked)]
                state_t, server_tiers_t, _err_t = self.server_tiers_info()
                if state_t == 'ok' and tt.WILDCARD_HEX not in server_tiers_t:
                    selected_cats = [h for h in selected_cats if h in server_tiers_t]
                if not selected_cats:
                    continue
                buckets = self.bch_buckets(wallet)
                bch_ops = outpoints(c for _, cs in buckets for c in cs)
                wanted, sigs_by_hex = [], {}
                for h in selected_cats:
                    unfused_h = overview[h].unfused
                    if not unfused_h:
                        continue
                    cur_sig = (outpoints(unfused_h), bch_ops | outpoints(colocated_bch_coins(wallet, {c['address'] for c in unfused_h})))
                    sigs_by_hex[h] = cur_sig
                    prev = last_sigs.get(h)
                    if not_before.get(h, now) <= now or (prev is not None and now >= prev[0] + AUTO_COIN_CHANGE_FLOOR and cur_sig != prev[1]):
                        not_before.pop(h, None)
                        wanted.append(h)
                if wanted:
                    self._rng().shuffle(wanted)
                for hex_id in wanted:
                    unfused = overview[hex_id].unfused
                    if self.fits_nothing(wallet, hex_id, sigs_by_hex[hex_id][0], bch_ops=sigs_by_hex[hex_id][1]):
                        continue
                    _st_cat, cat_tiers, cat_max_comp, cat_srv_params = self.server_category_planning(
                        hex_id, with_params=True)
                    can_fund, _depth_f, reason_f = self.bch_funding_status(
                        wallet, unfused, buckets, token_tiers=cat_tiers, max_components=cat_max_comp,
                        server_params=cat_srv_params)
                    if not can_fund and reason_f != 'inconclusive':
                        continue
                    chosen_hex_id = hex_id
                    chosen_sig = sigs_by_hex[hex_id]
                    break
                if chosen_hex_id is None and self.on_prepare_needed is not None and get_auto_prepare(wallet):
                    prep_plan = self.plan_coin_preparation(wallet, categories=selected_cats, include_optional=False)
                    if prep_plan is not None and prep_plan.required:
                        if self._prompted_prep_sig.get(wallet) != prep_plan.state_sig:
                            self._prompted_prep_sig[wallet] = prep_plan.state_sig
                            prep_prompts.append((wallet, prep_plan))
            if chosen_hex_id is None:
                continue
            category = category_bytes(chosen_hex_id)
            try:
                self.start_fusion(wallet, password, category, inactive_timeout=inactive_timeout,
                                  auto_gen=auto_gen, expected_server=server)
                with wallet.lock:
                    self.next_auto.setdefault(wallet, {})[chosen_hex_id] = now + AUTO_INTERVAL
                    if chosen_sig is not None:
                        self._last_auto_sig.setdefault(wallet, {})[chosen_hex_id] = (now, chosen_sig)
                self.print_error("started CashTokenFusion for", chosen_hex_id)
            except RuntimeError as e:
                self.print_error(f"CashTokenFusion not started: {e}")
        cb = self.on_prepare_needed
        if cb is not None:
            for wallet, prep_plan in prep_prompts:
                try:
                    cb(wallet, prep_plan)
                except Exception as e:
                    self.print_error(f"CashTokenFusion prepare prompt failed: {e!r}")

    @staticmethod
    def _collect_server_children(srv, extra_ctls=(), extra_coverts=(), extra_handlers=()):
        with getattr(srv, 'lock', nullcontext()):
            ctls = set(extra_ctls) | set(getattr(srv, '_active_controllers', ()))
            coverts = set(extra_coverts) | set(getattr(srv, '_covert_servers', ()))
            surviving = getattr(srv, '_surviving_handlers', None)
            if isinstance(surviving, set):
                live_surv = {h for h in surviving if getattr(h, 'is_alive', lambda: False)()}
                surviving.intersection_update(live_surv)
            else:
                live_surv = set(surviving or ())
            handlers = set(extra_handlers) | set(getattr(srv, 'spawned_clients', ())) | live_surv
        for ctl in ctls:
            cov = getattr(ctl, '_covert_server', None)
            if cov is not None:
                coverts.add(cov)
            handlers.update(getattr(ctl, 'clients', ()))
            handlers.update(getattr(ctl, '_surviving_handlers', ()))
        for cov in coverts:
            with getattr(cov, 'lock', nullcontext()):
                handlers.update(getattr(cov, 'spawned_clients', ()))
        return ctls, coverts, handlers

    def _prune_draining_locked(self, join_timeout=0.0):
        """Re-check (and optionally join) servers/controllers/covert listeners/handlers under _server_lock."""
        still = []
        deadline = time.monotonic() + join_timeout if join_timeout > 0 else 0.0
        cur_thread = threading.current_thread()

        def _join_rem(thread_obj):
            if join_timeout <= 0 or thread_obj is cur_thread:
                return
            if not getattr(thread_obj, 'is_alive', lambda: False)():
                return
            rem = deadline - time.monotonic()
            if rem > 0:
                thread_obj.join(timeout=rem)

        for entry in self._draining_servers:
            if len(entry) == 3:
                srv, ctls, coverts = entry
                handlers = set()
            else:
                srv, ctls, coverts, handlers = entry
            ctls, coverts, handlers = self._collect_server_children(srv, ctls, coverts, handlers)
            if join_timeout > 0:
                _join_rem(srv)
                ctls, coverts, handlers = self._collect_server_children(srv, ctls, coverts, handlers)
                for ctl in list(ctls):
                    _join_rem(ctl)
                ctls, coverts, handlers = self._collect_server_children(srv, ctls, coverts, handlers)
                for cov in list(coverts):
                    _join_rem(cov)
                ctls, coverts, handlers = self._collect_server_children(srv, ctls, coverts, handlers)
                for h in list(handlers):
                    _join_rem(h)
                ctls, coverts, handlers = self._collect_server_children(srv, ctls, coverts, handlers)
            alive_ctls = {ctl for ctl in ctls if ctl.is_alive()}
            alive_coverts = {cov for cov in coverts if getattr(cov, 'is_alive', lambda: False)()}
            alive_handlers = {h for h in handlers if getattr(h, 'is_alive', lambda: False)()}
            if srv.is_alive() or alive_ctls or alive_coverts or alive_handlers:
                still.append((srv, alive_ctls, alive_coverts, alive_handlers))
        self._draining_servers = still
        return bool(still)

    def is_server_draining(self):
        with self._server_lock:
            return self._prune_draining_locked(join_timeout=0.0)

    def live_server(self):
        """Return the active local TokenFusionServer, moving any surviving children to draining state on exit."""
        with self._server_lock:
            srv = self.server
            if srv is not None and not srv.is_alive():
                ctls, coverts, handlers = self._collect_server_children(srv)
                alive_ctls = {c for c in ctls if c.is_alive()}
                alive_coverts = {c for c in coverts if getattr(c, 'is_alive', lambda: False)()}
                alive_handlers = {h for h in handlers if getattr(h, 'is_alive', lambda: False)()}
                if alive_ctls or alive_coverts or alive_handlers:
                    self._draining_servers.append((srv, alive_ctls, alive_coverts, alive_handlers))
                self.server = None
                return None
            return srv

    def start_server(self, network, bindhost, port, token_tiers, upnp=None, announcehost=None, donation_address=None,
                     ssl_context=None, exempt_testnet=True):
        """Start a TokenFusionServer."""
        from .token_server import TokenFusionServer
        with self._server_lock:
            if self.server is not None:
                if self.server.is_alive():
                    raise RuntimeError("CashTokenFusion server already running")
                ctls, coverts, handlers = self._collect_server_children(self.server)
                alive_ctls = {c for c in ctls if c.is_alive()}
                alive_coverts = {c for c in coverts if getattr(c, 'is_alive', lambda: False)()}
                alive_handlers = {h for h in handlers if getattr(h, 'is_alive', lambda: False)()}
                if alive_ctls or alive_coverts or alive_handlers:
                    self._draining_servers.append((self.server, alive_ctls, alive_coverts, alive_handlers))
                self.server = None
            if self._prune_draining_locked(join_timeout=0.0):
                raise RuntimeError("previous CashTokenFusion server is still shutting down")
            srv = TokenFusionServer(self.plugin.config, network, bindhost, port, token_tiers, upnp=upnp,
                                    announcehost=announcehost, donation_address=donation_address,
                                    ssl_context=ssl_context, exempt_testnet=exempt_testnet)
            try:
                srv.start()
            except Exception:
                srv.stop('failed to start')
                if srv.is_alive():
                    self._draining_servers.append((srv, set(), set(), set()))
                raise
            self.server = srv
            return srv.host, srv.port

    def start_server_from_args(self, network, args):
        from .plugin import get_upnp
        args = list(args)
        words = args[3:]
        known_flags = ('upnp', 'enforceiplimits')
        flags = [word for word in words if word in known_flags]
        tls_args = {}
        addresses = []
        for word in words:
            if word in known_flags:
                continue
            if word.startswith(('cert=', 'key=')):
                k, v = word.split('=', 1)
                if k in tls_args or not v:
                    raise ValueError('duplicate or empty %s argument' % k)
                tls_args[k] = v
            else:
                addresses.append(word)
        if (len(args) < 3 or len(set(flags)) != len(flags) or len(addresses) > 1
                or (bool(tls_args) and set(tls_args) != {'cert', 'key'})
                or not all(Address.is_valid(address) for address in addresses)):
            raise ValueError('expecting <bindhost>(,<announcehost>) <port> <tokens.json> [upnp] '
                             '[enforceiplimits] [cert=<pem> key=<pem>] [<donation address>]')
        bindhost, *extrahosts = args[0].split(',')
        if len(extrahosts) > 1:
            raise ValueError('too many hosts')
        with open(args[2], 'rb') as f:
            raw = f.read(MAX_TOKEN_CONFIG_BYTES + 1)
        if len(raw) > MAX_TOKEN_CONFIG_BYTES:
            raise ValueError('CashTokenFusion config file is too large')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as e:
            raise ValueError('CashTokenFusion config is not valid UTF-8: %s' % e) from e
        token_tiers = token_tiers_from_json(text)
        ssl_context = None
        if tls_args:
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_context.load_cert_chain(certfile=tls_args['cert'], keyfile=tls_args['key'])
        return self.start_server(network, bindhost, int(args[1]), token_tiers,
                                 upnp=get_upnp() if 'upnp' in flags else None,
                                 announcehost=extrahosts[0] if extrahosts else None,
                                 donation_address=Address.from_string(addresses[0]) if addresses else None,
                                 ssl_context=ssl_context,
                                 exempt_testnet='enforceiplimits' not in flags)

    def stop_server(self):
        with self._server_lock:
            server, self.server = self.server, None
            if server is not None:
                controllers, coverts, handlers = self._collect_server_children(server)
                server.stop('server stopped by operator')
                controllers, coverts, handlers = self._collect_server_children(server, controllers, coverts, handlers)
                for cov in coverts:
                    stop_fn = getattr(cov, 'stop', None)
                    if callable(stop_fn):
                        try:
                            stop_fn()
                        except Exception:
                            pass
                self._draining_servers.append((server, controllers, coverts, handlers))
            if self._prune_draining_locked(join_timeout=3.0):
                n_srv = sum(1 for srv, _ctls, _covs, _hs in self._draining_servers if srv.is_alive())
                n_ctl = sum(len(ctls) for _srv, ctls, _covs, _hs in self._draining_servers)
                n_cov = sum(len(covs) for _srv, _ctls, covs, _hs in self._draining_servers)
                n_hnd = sum(len(hs) for _srv, _ctls, _covs, hs in self._draining_servers)
                if n_srv:
                    self.print_error("WARNING: CashTokenFusion server listener did not exit within shutdown timeout")
                if n_ctl:
                    self.print_error(f"WARNING: {n_ctl} CashTokenFusion controller(s) did not exit within shutdown timeout")
                if n_cov:
                    self.print_error(f"WARNING: {n_cov} CashTokenFusion covert listener(s) did not exit within shutdown timeout")
                if n_hnd:
                    self.print_error(f"WARNING: {n_hnd} CashTokenFusion client handler(s) did not exit within shutdown timeout")
                return False
        return True

    def server_pools(self):
        server = self.live_server()
        return None if server is None else waiting_at(server)
