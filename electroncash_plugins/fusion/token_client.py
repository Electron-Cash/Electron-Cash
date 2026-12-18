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
"""CashTokenFusion client thread (protocol `alpha13-token1`)."""

import math
import secrets
import socks
import threading
import time
from collections import namedtuple
from random import Random

from electroncash import token

from . import fusion_token_pb2 as token_pb
from . import token_protocol as tt
from .comms import get_current_genesis_hash, recv_pb, send_pb
from .conf import Conf
from .connection import open_connection
from .fusion import (Fusion, MAX_COMPONENTS, MAX_EXCESS_FEE, MAX_FEE, MIN_TX_COMPONENTS,
                     max_random_output_draw, random_outputs_for_tier)
from .protocol import Protocol
from .util import FusionError, component_fee, sha256, size_of_input, size_of_output

MIN_PLAIN_OUTPUTS = 4
TOKEN_FUZZ_FEE_MAX = 1000
PREFERRED_UNITS = (5, 60)
PLAN_TRIES = 20
MAX_REPORTED_WAIT = 3600
HARD_WAIT_GRACE = 1500
MAX_TOKEN_ROUNDS = 6

TokenTierPlan = namedtuple('TokenTierPlan', 'plain fused remainders excess_fee')


def short_category(hex_id):
    return '%s...%s' % (hex_id[:6], hex_id[-6:])


def format_token_name(hex_id, token_meta=None):
    short = short_category(hex_id)
    if token_meta is None:
        return short
    name = token_meta.format_token_display_name(hex_id)
    return name.replace(hex_id, short) if name else short


def resolve_token_name(plugin, wallet, category):
    hex_id = bytes(category)[::-1].hex()
    weak_window = getattr(wallet, 'weak_window', None)
    window = weak_window() if weak_window else None
    token_meta = getattr(window, 'token_meta', None) or getattr(getattr(plugin, 'gui', None), 'token_meta', None)
    return format_token_name(hex_id, token_meta)


def _min_fee_token_split(total_units, n_fused, quantum, max_units, *, maximize=False, feerate=None):
    """Return a list of `n_fused` unit counts in [1, max_units] summing to `total_units`
    that globally minimizes (or maximizes when `maximize=True`) total per-output component
    fees at `feerate` (defaulting to `MIN_COMPONENT_FEERATE` when omitted).

    Returns None iff no valid split exists.
    """
    if n_fused < 1 or total_units < n_fused or total_units > n_fused * max_units:
        return None
    rate = tt.MIN_COMPONENT_FEERATE if feerate is None else feerate
    # CashToken CompactSize byte widths for positive fungible amounts:
    # <= 252 (1B), <= 65535 (3B), <= 4294967295 (5B), <= 2^63-1 (9B).
    # Every amount within a CompactSize width class produces the same serialized P2PKH
    # token output size and therefore the exact same rounded component fee.
    classes = []
    prev_hi = 0
    for limit_amt, _width in ((252, 1), (0xFFFF, 3), (0xFFFFFFFF, 5), (tt.MAX_TOKEN_AMOUNT, 9)):
        hi_u = min(max_units, limit_amt // quantum)
        if hi_u > prev_hi:
            lo_u = prev_hi + 1
            fee_u = token_output_fee(bytes(32), lo_u * quantum, rate)
            classes.append((lo_u, hi_u, fee_u))
            prev_hi = hi_u
        if prev_hi >= max_units:
            break
    if not classes:
        return None

    best_fee = None
    best_counts = None
    m = len(classes)
    max_class_fee = classes[-1][2]

    def search(idx, rem_n, min_s, max_s, fee_s, counts):
        nonlocal best_fee, best_counts
        if best_fee is not None:
            if maximize:
                if fee_s + rem_n * max_class_fee <= best_fee:
                    return
            else:
                if fee_s + rem_n * classes[idx][2] >= best_fee:
                    return
        if idx == m - 1:
            lo, hi, f_u = classes[idx]
            lo_tot = min_s + rem_n * lo
            hi_tot = max_s + rem_n * hi
            if lo_tot <= total_units <= hi_tot:
                tot_f = fee_s + rem_n * f_u
                if best_fee is None or (tot_f > best_fee if maximize else tot_f < best_fee):
                    best_fee = tot_f
                    best_counts = counts + (rem_n,)
            return
        lo, hi, f_u = classes[idx]
        # Explore extreme counts first for tighter pruning.
        order = range(0, rem_n + 1) if maximize else range(rem_n, -1, -1)
        for c in order:
            search(idx + 1, rem_n - c, min_s + c * lo, max_s + c * hi, fee_s + c * f_u, counts + (c,))

    search(0, n_fused, 0, 0, 0, ())
    if best_counts is None:
        return None
    parts = [lo for (lo, _hi, _f), c in zip(classes, best_counts) for _ in range(c)]
    surplus = total_units - sum(parts)
    idx = 0
    for (lo, hi, _f), c in zip(classes, best_counts):
        cap = hi - lo
        for _ in range(c):
            if surplus <= 0:
                break
            add = min(cap, surplus)
            parts[idx] += add
            surplus -= add
            idx += 1
    return [u * quantum for u in parts]


def token_output_fee(category, amount, feerate):
    """Fee for a P2PKH token output (prefix included)."""
    return component_fee(size_of_output(token.wrap_spk(tt.fungible(category, amount), bytes(25))), feerate)


def choose_quanta(amounts, token_tiers):
    """Sorted list of quanta from `token_tiers` (quantum -> TokenTier) that fit `amounts`."""
    low, high = PREFERRED_UNITS
    mid = (low * high) ** 0.5
    units = {}
    for quantum, token_tier in token_tiers.items():
        count = sum(amount // quantum for amount in amounts)
        if 1 <= count <= tt.max_safe_units(token_tier) and min(amounts) >= quantum:
            units[quantum] = count
    preferred = sorted(quantum for quantum, count in units.items() if low <= count <= high)
    if len(preferred) > tt.MAX_SELECTED_QUANTA:
        preferred = sorted(sorted(preferred, key=lambda q: (max(mid / units[q], units[q] / mid), q))
                           [:tt.MAX_SELECTED_QUANTA])
    if preferred or not units:
        return preferred
    return [min(units, key=lambda quantum: (max(low / units[quantum], units[quantum] / high), quantum))]


def eligible_quanta(inputs, token_tiers):
    """Rank only tiers that accept every (token data, satoshis) pair."""
    inputs = list(inputs)
    fitting = {q: tier for q, tier in token_tiers.items()
               if all(tt.is_token_tier_coin(td, sats, tier) for td, sats in inputs)}
    return choose_quanta([td.amount for td, _ in inputs], fitting)


def describe_pools(token_tier_statuses, registered):
    """Return (status_text, min_time_remaining_or_None) for registered CashTokenFusion pools."""
    best_fraction, best_time = 0.0, None
    seen = set()
    for status in token_tier_statuses:
        key = (status.tier, status.quantum)
        if key not in registered:
            raise FusionError('server reported status on a CashTokenFusion pool we are not registered for')
        if key in seen:
            raise FusionError('server reported duplicate CashTokenFusion pool status')
        seen.add(key)
        if status.min_players > 0:
            best_fraction = max(best_fraction, status.players / status.min_players)
        if status.HasField('time_remaining'):
            if status.time_remaining > MAX_REPORTED_WAIT:
                raise FusionError('server reported bogus wait time')
            best_time = status.time_remaining if best_time is None else min(best_time, status.time_remaining)
    pools = '%d of %d pools' % (len(token_tier_statuses), len(registered))
    if best_time is not None:
        return 'Starting in {}s ({})'.format(best_time, pools), best_time
    if best_fraction >= 1:
        return 'Starting soon ({})'.format(pools), None
    return '{:d}% full ({})'.format(round(best_fraction * 100), pools), None


def _wallet_token_tag(wallet, protocol_version, server_key, category):
    """Derive a per-wallet/server/network/category PoolTag from a secret never sent over plain CashFusion."""
    lock = getattr(wallet, 'lock', None)
    if lock is not None:
        with lock:
            secret = getattr(wallet, '_cashtokenfusion_tag_secret', None)
            if secret is None:
                secret = secrets.token_bytes(32)
                wallet._cashtokenfusion_tag_secret = secret
    else:
        secret = getattr(wallet, '_cashtokenfusion_tag_secret', None)
        if secret is None:
            secret = secrets.token_bytes(32)
            wallet._cashtokenfusion_tag_secret = secret
    host, port, ssl = server_key
    server_id = f'{host}:{port}:{int(bool(ssl))}'.encode('utf-8')
    return sha256(b'CashTokenFusionTag' + secret + protocol_version + get_current_genesis_hash()
                  + server_id + bytes(category))[:20]


def _tor_socks_opts(tor_host, tor_port, prefix):
    if tor_host is None or tor_port is None:
        return None
    unique = f'{prefix}_{secrets.token_urlsafe(8)}'
    return dict(proxy_type=socks.SOCKS5, proxy_addr=tor_host, proxy_port=tor_port, proxy_rdns=True,
                proxy_username=unique, proxy_password=unique)


def group_server_tiers(token_tiers):
    """Validate and group TokenTier messages into {category_hex: (TokenTier, ...)} sorted by quantum.

    Wildcard templates (32 zero bytes) are keyed under `tt.WILDCARD_HEX`.
    """
    by_key, wildcard = tt.validate_token_tiers(token_tiers, err_cls=FusionError)
    by_cat = {}
    for (cat, _q), tier in by_key.items():
        by_cat.setdefault(bytes(cat)[::-1].hex(), []).append(tier)
    if wildcard:
        by_cat[tt.WILDCARD_HEX] = list(wildcard.values())
    return {hex_id: tuple(sorted(tiers, key=lambda t: t.quantum)) for hex_id, tiers in by_cat.items()}


def plannable_token_tiers(token_tiers, min_excess_fee, max_excess_fee):
    """Filter `token_tiers` ({quantum: TokenTier}) to those whose mandatory fee-fuzz base fits the server cap."""
    max_fuzz_cap = min(MAX_EXCESS_FEE, max_excess_fee) - min_excess_fee
    return {
        q: tier for q, tier in token_tiers.items()
        if max_fuzz_cap >= max(TOKEN_FUZZ_FEE_MAX, tier.output_value + 200,
                               tier.max_input_value - tier.min_input_value)
    }


def practical_max_plain_bch(available_tiers, max_plain_outputs, offset_per_output):
    """Practical plain-BCH budget (sats) reliably absorbable by `random_outputs_for_tier`."""
    pos = [s for s in available_tiers if s > 0]
    if not pos or max_plain_outputs < 1:
        return 0
    k = max_plain_outputs + 1
    return int((k + 3.5 * math.sqrt(k)) * max(pos)) + k * offset_per_output


def _token_tier_structural_feasibility(category, coins, token_amounts, token_tier, *,
                                       available_tiers, num_components, component_feerate,
                                       min_excess_fee, max_excess_fee, practical=False):
    """Deterministically evaluate structural feasibility for `(coins, token_amounts)` under `token_tier`.

    Returns a dict of precomputed bounds & `viable_counts` when structurally feasible, or `None`
    when deterministically impossible regardless of random token splits or fee/output draws.
    When `practical=True`, replaces the 53-bit extreme-tail upper bound with `practical_max_plain_bch`
    so unabsorbable multi-BCH inputs are immediately classified as infeasible for UI and retry logic.
    """
    feerate = component_feerate
    token_coins = [(coins[outpoint][1], amount) for outpoint, amount in token_amounts.items()]
    if not all(token_tier.min_input_value <= sats <= token_tier.max_input_value for sats, _amount in token_coins):
        return None
    amounts = [amount for _sats, amount in token_coins]
    num_inputs = len(coins)
    num_distinct = len(set(pubkey for pubkey, _sats in coins.values()))
    num_remainders = sum(1 for a in amounts if a % token_tier.quantum)
    max_components = min(num_components, MAX_COMPONENTS)
    if num_inputs - num_distinct > max_components - MIN_TX_COMPONENTS:
        return None
    max_fused = min(tt.MAX_OWN_FUSED_OUTPUTS, max_components - num_inputs - num_remainders - MIN_PLAIN_OUTPUTS)
    if max_fused < 1:
        return None
    sum_inputs_value = sum(sats for _pubkey, sats in coins.values())
    input_fees = sum(component_fee(size_of_input(pubkey), feerate) for pubkey, _sats in coins.values())
    fee_per_output = component_fee(34, feerate)
    offset_per_output = Protocol.MIN_OUTPUT + fee_per_output
    max_fuzz_cap = min(MAX_EXCESS_FEE - min_excess_fee, max_excess_fee - min_excess_fee)
    base_fuzz = max(TOKEN_FUZZ_FEE_MAX, token_tier.output_value + 200,
                    token_tier.max_input_value - token_tier.min_input_value)
    if max_fuzz_cap < base_fuzz:
        return None
    # Restrict fused output count to the affordable [min_fused, max_fused] interval
    # (cost is convex in n_fused: too few force extra plain outputs to hit MIN_TX_COMPONENTS,
    # while too many exceed the BCH budget).
    rem_cost = sum(token_tier.output_value + token_output_fee(category, a % token_tier.quantum, feerate)
                   for a in amounts if a % token_tier.quantum)
    total_units = sum(a // token_tier.quantum for a in amounts)
    n_min_struct = -(-total_units // token_tier.max_units) if total_units >= 1 else 1
    n_max_struct = min(max_fused, total_units)
    if total_units < 1 or n_min_struct > n_max_struct:
        return None
    budget = sum_inputs_value - input_fees - rem_cost - min_excess_fee
    pos_tiers = [scale for scale in available_tiers if scale > 0]
    if not pos_tiers:
        return None
    tier_bounds = [
        (
            scale,
            min(max(base_fuzz, scale // 1_000), max_fuzz_cap),
            max_random_output_draw(scale),
            math.ceil(-math.log1p(-math.ldexp(1.0, -53)) / (1.0 / scale)),
        )
        for scale in pos_tiers
    ]

    # Deterministically classify structural feasibility across ALL eligible fused-output counts
    # independently of the random token split so an unlucky high-count draw can never mark a
    # feasible coin set as deterministically impossible.
    own_tok_total = sum(amounts)
    req_foreign_in = max(
        tt.MIN_FOREIGN_TOKEN_INPUTS,
        max(token_tier.min_token_inputs, tt.MIN_PLAYERS) - len(amounts),
    )
    viable_counts = []
    affordable = []
    min_opt_by_count = {}
    for n_fused in range(n_min_struct, n_max_struct + 1):
        req_foreign_out = max(
            tt.MIN_FOREIGN_FUSED_OUTPUTS,
            token_tier.min_fused_outputs - n_fused,
        )
        if own_tok_total + max(req_foreign_in, req_foreign_out) * token_tier.quantum > tt.MAX_TOKEN_AMOUNT:
            continue
        max_plain_n = max_components - num_inputs - (n_fused + num_remainders)
        min_plain_n = max(MIN_PLAIN_OUTPUTS, MIN_TX_COMPONENTS - num_distinct - n_fused - num_remainders)
        if max_plain_n < min_plain_n:
            continue
        opt_n = _min_fee_token_split(total_units, n_fused, token_tier.quantum, token_tier.max_units,
                                     feerate=feerate)
        if opt_n is None:
            continue
        max_opt_n = _min_fee_token_split(total_units, n_fused, token_tier.quantum, token_tier.max_units,
                                         maximize=True, feerate=feerate)
        min_tok_cost_n = sum(token_tier.output_value + token_output_fee(category, a, feerate) for a in opt_n)
        max_tok_cost_n = sum(token_tier.output_value + token_output_fee(category, a, feerate) for a in max_opt_n)
        max_avail_n = budget - min_tok_cost_n
        min_avail_n_no_fuzz = budget - max_tok_cost_n
        # random_outputs_for_tier requires at least one positive exponential draw (all-zero draws
        # yield cumsum[-1] == 0 -> ZeroDivisionError) and strict absorption in <= max_plain_n + 1 draws.
        feasible_tier = any(
            max_avail_n >= min_plain_n * offset_per_output + min_pos_draw
            and (min_avail_n_no_fuzz - fuzz_max) < (
                practical_max_plain_bch((scale,), max_plain_n, offset_per_output)
                if practical else (max_plain_n + 1) * (max_draw + offset_per_output)
            )
            for scale, fuzz_max, max_draw, min_pos_draw in tier_bounds
        )
        if not feasible_tier:
            continue
        viable_counts.append(n_fused)
        min_opt_by_count[n_fused] = opt_n
        if max_tok_cost_n + min_plain_n * offset_per_output < budget:
            affordable.append(n_fused)

    if not viable_counts:
        return None
    return dict(
        feerate=feerate,
        amounts=amounts,
        num_inputs=num_inputs,
        num_distinct=num_distinct,
        max_components=max_components,
        sum_inputs_value=sum_inputs_value,
        input_fees=input_fees,
        fee_per_output=fee_per_output,
        offset_per_output=offset_per_output,
        tier_bounds=tier_bounds,
        viable_counts=viable_counts,
        affordable=affordable,
        min_opt_by_count=min_opt_by_count,
    )


def is_token_tier_structurally_feasible(category, coins, token_amounts, token_tier, *,
                                        available_tiers, num_components, component_feerate,
                                        min_excess_fee, max_excess_fee, practical=False):
    """True iff `(coins, token_amounts)` has a structurally viable output plan under `token_tier`."""
    return _token_tier_structural_feasibility(
        category, coins, token_amounts, token_tier,
        available_tiers=available_tiers,
        num_components=num_components,
        component_feerate=component_feerate,
        min_excess_fee=min_excess_fee,
        max_excess_fee=max_excess_fee,
        practical=practical,
    ) is not None


def is_token_coins_structurally_feasible(category, coins, token_amounts, token_tiers, *,
                                         available_tiers, num_components, component_feerate,
                                         min_excess_fee, max_excess_fee, practical=False):
    """True iff `(coins, token_amounts)` is structurally feasible for at least one eligible tier in `token_tiers`."""
    if not token_amounts or len(token_amounts) > tt.MAX_OWN_TOKEN_INPUTS or not available_tiers:
        return False
    plannable = plannable_token_tiers(token_tiers, min_excess_fee, max_excess_fee)
    if not plannable:
        return False
    coin_pairs = [(tt.fungible(category, amount), coins[op][1]) for op, amount in token_amounts.items()]
    for q, tier in plannable.items():
        if not all(tt.is_token_tier_coin(td, sats, tier) for td, sats in coin_pairs):
            continue
        if not 1 <= sum(td.amount // q for td, _s in coin_pairs) <= tt.max_safe_units(tier):
            continue
        if is_token_tier_structurally_feasible(
            category, coins, token_amounts, tier,
            available_tiers=available_tiers,
            num_components=num_components,
            component_feerate=component_feerate,
            min_excess_fee=min_excess_fee,
            max_excess_fee=max_excess_fee,
            practical=practical,
        ):
            return True
    return False


def plan_token_tier_outputs(category, coins, token_amounts, token_tier, *,
                            available_tiers, num_components, component_feerate,
                            min_excess_fee, max_excess_fee, rng, randbelow=secrets.randbelow):
    """Return `({BCH_tier: TokenTierPlan}, structurally_feasible)` for `coins` under `token_tier`."""
    struct = _token_tier_structural_feasibility(
        category, coins, token_amounts, token_tier,
        available_tiers=available_tiers,
        num_components=num_components,
        component_feerate=component_feerate,
        min_excess_fee=min_excess_fee,
        max_excess_fee=max_excess_fee,
    )
    if struct is None:
        return {}, False
    feerate = struct['feerate']
    amounts = struct['amounts']
    num_inputs = struct['num_inputs']
    num_distinct = struct['num_distinct']
    max_components = struct['max_components']
    sum_inputs_value = struct['sum_inputs_value']
    input_fees = struct['input_fees']
    fee_per_output = struct['fee_per_output']
    offset_per_output = struct['offset_per_output']
    tier_bounds = struct['tier_bounds']
    viable_counts = struct['viable_counts']
    affordable = struct['affordable']
    min_opt_by_count = struct['min_opt_by_count']
    structurally_feasible = True
    viable_set = set(viable_counts)
    rems_fixed = [a % token_tier.quantum for a in amounts if a % token_tier.quantum]
    # Draw one uniform fuzz_fee per positive scale so fallback retries over alternative
    # viable fused-output counts neither re-invoke randbelow() nor bias fuzz_fee selection.
    fuzz_fees = {scale: randbelow(fuzz_fee_max + 1) for scale, fuzz_fee_max, _max_draw, _min_pos in tier_bounds}

    def _draw_plans_for_split(cand_split):
        fused_c, rems_c = cand_split
        tok_outs_c = fused_c + rems_c
        max_plain_c = max_components - num_inputs - len(tok_outs_c)
        min_plain_c = max(MIN_PLAIN_OUTPUTS, MIN_TX_COMPONENTS - num_distinct - len(tok_outs_c))
        if max_plain_c < min_plain_c:
            return {}
        tok_cost_c = sum(token_tier.output_value + token_output_fee(category, a, feerate)
                         for a in tok_outs_c)
        out_plans = {}
        for scale, _fuzz_fee_max, _max_draw, min_pos_draw in tier_bounds:
            excess_fee = min_excess_fee + fuzz_fees[scale]
            avail_for_outputs = sum_inputs_value - input_fees - tok_cost_c - excess_fee
            if avail_for_outputs < offset_per_output * min_plain_c + min_pos_draw:
                continue
            for _attempt in range(PLAN_TRIES):
                outputs = random_outputs_for_tier(rng, avail_for_outputs, scale, offset_per_output, max_plain_c)
                if outputs and len(outputs) >= min_plain_c:
                    out_plans[scale] = TokenTierPlan(tuple(o - fee_per_output for o in outputs), tuple(fused_c),
                                                     tuple(rems_c), excess_fee)
                    break
        return out_plans

    def _pick_split(counts):
        if not counts:
            return None
        cand = tt.split_token_amounts(
            amounts, token_tier, rng, max_outputs=counts[-1], min_outputs=counts[0],
        )
        if cand is not None and len(cand[0]) in viable_set:
            cand_outs = cand[0] + cand[1]
            cand_min_plain = max(MIN_PLAIN_OUTPUTS, MIN_TX_COMPONENTS - num_distinct - len(cand_outs))
            cand_tok_cost = sum(token_tier.output_value + token_output_fee(category, a, feerate)
                                for a in cand_outs)
            if sum_inputs_value - input_fees - cand_tok_cost - min_excess_fee > cand_min_plain * offset_per_output:
                return cand
        return None

    split = _pick_split(affordable)
    if split is None:
        for _attempt in range(8):
            split = _pick_split(viable_counts)
            if split is not None:
                break
    if split is None:
        split = (min_opt_by_count[viable_counts[0]], rems_fixed)

    plans = _draw_plans_for_split(split)
    if not plans and len(viable_counts) > 1:
        # Retry remaining viable fused-output counts (preferring >= 2 ascending first, then 1)
        # reusing the same per-scale fuzz_fees so no usable output count is ever skipped.
        tried_n = len(split[0])
        retry_order = [n for n in viable_counts if n >= 2 and n != tried_n]
        if 1 in viable_set and tried_n != 1:
            retry_order.append(1)
        for cand_n in retry_order:
            alt_split = _pick_split([cand_n]) or (min_opt_by_count[cand_n], rems_fixed)
            plans = _draw_plans_for_split(alt_split)
            if plans:
                break
    return plans, structurally_feasible


def plan_token_coins(category, coins, token_amounts, token_tiers, *,
                     available_tiers, num_components, component_feerate,
                     min_excess_fee, max_excess_fee, rng, randbelow=secrets.randbelow,
                     plan_tier_fn=None):
    """Plan `(plans, quanta, bch_tiers, structurally_feasible)` for `(coins, token_amounts)`.

    `plans` maps `(bch_tier, quantum) -> TokenTierPlan`. `structurally_feasible` is True
    whenever at least one eligible quantum had enough plain-output budget before randomized
    excess-fee or output draws, so stochastic misses never poison negative-eligibility caches.
    """
    if not token_amounts or len(token_amounts) > tt.MAX_OWN_TOKEN_INPUTS or not available_tiers:
        return {}, [], [], False
    plannable = plannable_token_tiers(token_tiers, min_excess_fee, max_excess_fee)
    if not plannable:
        return {}, [], [], False
    if plan_tier_fn is None:
        def plan_tier_fn(tier):
            return plan_token_tier_outputs(
                category, coins, token_amounts, tier,
                available_tiers=available_tiers,
                num_components=num_components,
                component_feerate=component_feerate,
                min_excess_fee=min_excess_fee,
                max_excess_fee=max_excess_fee,
                rng=rng,
                randbelow=randbelow,
            )

    coin_pairs = [(tt.fungible(category, amount), coins[op][1]) for op, amount in token_amounts.items()]
    # Filter out tiers whose mandatory fee-fuzz base exceeds this server's excess-fee cap
    # before preference ranking so an unplannable preferred tier never masks a feasible tier.
    primary_quanta = eligible_quanta(coin_pairs, plannable)
    tiers_of = {}
    plans = {}
    structurally_feasible = False

    def _try_quantum(quantum):
        nonlocal structurally_feasible
        token_tier_plans, feasible = plan_tier_fn(plannable[quantum])
        if feasible:
            structurally_feasible = True
        if token_tier_plans:
            tiers_of[quantum] = set(token_tier_plans)
            plans.update(((tier, quantum), plan) for tier, plan in token_tier_plans.items())
            return True
        return False

    for quantum in primary_quanta:
        _try_quantum(quantum)
    if not tiers_of:
        # Also try any remaining fitting quanta outside the preferred band before failing.
        tried = set(primary_quanta)
        remaining = [q for q, tier in sorted(plannable.items())
                     if q not in tried
                     and all(tt.is_token_tier_coin(td, sats, tier) for td, sats in coin_pairs)
                     and 1 <= sum(td.amount // q for td, _s in coin_pairs) <= tt.max_safe_units(tier)]
        for quantum in remaining:
            if _try_quantum(quantum):
                break
    quanta = sorted(tiers_of)
    tiers = set.intersection(*tiers_of.values()) if tiers_of else set()
    if quanta and not tiers:
        quanta = [max(quanta, key=lambda quantum: (len(tiers_of[quantum]), -quantum))]
        tiers = tiers_of[quanta[0]]
    final_plans = {(tier, quantum): plans[tier, quantum] for tier in tiers for quantum in quanta}
    return final_plans, quanta, sorted(tiers), structurally_feasible


def _validate_server_hello(reply):
    """Validate mandatory CashTokenFusion ServerHello parameters and full token_tiers list.

    Shared by anonymous tier discovery (`fetch_server_tiers`) and live `TokenFusion.greet()`
    so both paths enforce identical BCH-tier and token-tier validity rules.
    Returns `(by_key, wildcard_tiers, bch_tiers_tuple)`.
    """
    if not tt.MIN_COMPONENT_FEERATE <= reply.component_feerate <= tt.MAX_TOKEN_COMPONENT_FEERATE:
        raise FusionError('bad config on server: component feerate out of range')
    if reply.min_excess_fee > 400:
        raise FusionError('bad config on server: min_excess_fee too high')
    if reply.max_excess_fee < reply.min_excess_fee:
        raise FusionError('bad config on server: max_excess_fee below min_excess_fee')
    if reply.max_excess_fee - reply.min_excess_fee < TOKEN_FUZZ_FEE_MAX:
        raise FusionError('bad config on server: excess fee fuzz range too small')
    tt.check_num_components(reply.num_components)
    if not reply.tiers:
        raise FusionError('bad config on server: no tiers')
    if len(reply.tiers) > tt.MAX_SERVER_BCH_TIERS:
        raise FusionError('bad config on server: too many tiers')
    seen_bch = set()
    bch_tiers = []
    for t in reply.tiers:
        if not 0 < t < (1 << 64):
            raise FusionError('bad config on server: invalid BCH tier')
        if t in seen_bch:
            raise FusionError('bad config on server: duplicate BCH tier')
        seen_bch.add(t)
        bch_tiers.append(t)
    if len(reply.token_tiers) > tt.MAX_SERVER_TOKEN_TIERS:
        raise FusionError('bad config on server: too many CashTokenFusion tiers')
    by_key, wildcard_tiers = tt.validate_token_tiers(reply.token_tiers, err_cls=FusionError)
    return by_key, wildcard_tiers, tuple(bch_tiers)


def _group_validated_tiers(by_key, wildcard_tiers):
    by_cat = {}
    for (cat, _q), tier in by_key.items():
        by_cat.setdefault(bytes(cat)[::-1].hex(), []).append(tier)
    if wildcard_tiers:
        by_cat[tt.WILDCARD_HEX] = list(wildcard_tiers.values())
    return {hex_id: tuple(sorted(tiers, key=lambda t: t.quantum)) for hex_id, tiers in by_cat.items()}


def fetch_server_tiers(host, port, ssl=False, tor_host=None, tor_port=None, timeout=5.0, *, with_params=False):
    """Anonymously query ServerHello from a CashTokenFusion server and return {category_hex: (TokenTier, ...)}.

    When `with_params=True`, returns `(tiers_by_hex, params_key)` where `params_key` captures all
    planning-relevant ServerHello parameters.
    """
    if tt.is_local_host(host):
        socks_opts = None
    else:
        socks_opts = _tor_socks_opts(tor_host, tor_port, 'CTF_hello')
        if socks_opts is None:
            raise FusionError('Tor proxy required to query remote CashTokenFusion server')
    conn = open_connection(host, port, conn_timeout=timeout, default_timeout=timeout, ssl=ssl, socks_opts=socks_opts)
    try:
        send_pb(conn, token_pb.ClientMessage,
                token_pb.ClientHello(version=tt.VERSION, genesis_hash=get_current_genesis_hash()),
                timeout=timeout)
        reply, mtype = recv_pb(conn, token_pb.ServerMessage, 'error', 'serverhello', timeout=timeout)
        if mtype == 'error':
            raise FusionError('server error: {!r}'.format(reply.message))
        by_key, wildcard_tiers, bch_tiers = _validate_server_hello(reply)
        grouped = _group_validated_tiers(by_key, wildcard_tiers)
        if with_params:
            params_key = (reply.num_components, reply.component_feerate,
                          reply.min_excess_fee, reply.max_excess_fee, bch_tiers)
            return grouped, params_key
        return grouped
    finally:
        conn.close()


class TokenFusion(Fusion):
    """Single-category CashTokenFusion client session."""
    wire = token_pb
    protocol_version = tt.VERSION
    max_rounds = MAX_TOKEN_ROUNDS
    require_confirmed_inputs = True

    def __init__(self, plugin, target_wallet, server_host, server_port, server_ssl, tor_host, tor_port, category,
                 chooser=None, on_no_plan=None):
        super().__init__(plugin, target_wallet, server_host, server_port, server_ssl, tor_host, tor_port)
        self.category = bytes(category)
        self.chooser = chooser
        self.on_no_plan = on_no_plan
        self.token_amounts = {}     # (prevout_hash, prevout_n) -> token amount
        self.token_tiers = {}       # quantum -> TokenTier for self.category
        self.token_tier = None      # chosen TokenTier once FusionBegin arrives
        self.plans = {}             # (BCH tier, quantum) -> TokenTierPlan
        self.output_tokens = []     # token amount per output in self.outputs (0 = plain)
        self._plan_had_feasible_tier = False
        self._server_req_seq = None
        self._preplanned_allocation = None
        self._selection_provenance = None

    def _begin_server_request(self):
        token_fusing = getattr(getattr(self, 'strong_plugin', None), 'token_fusing', None)
        if token_fusing is not None and hasattr(token_fusing, 'begin_server_request'):
            self._server_req_seq = token_fusing.begin_server_request(
                (self.server_host, self.server_port, self.server_ssl))

    def open_server_connection(self):
        """Route remote main control connections over an isolated Tor circuit to prevent IP-to-portfolio linkage."""
        TokenFusion._begin_server_request(self)
        if tt.is_local_host(self.server_host):
            socks_opts = None
        else:
            socks_opts = _tor_socks_opts(self.tor_host, self.tor_port, 'CTF_main')
            if socks_opts is None:
                raise FusionError('Tor proxy required for remote CashTokenFusion server')
        return open_connection(self.server_host, self.server_port, conn_timeout=15.0 if socks_opts else 5.0,
                               default_timeout=5.0, ssl=self.server_ssl, socks_opts=socks_opts)

    def start_covert(self):
        """Require Tor whenever FusionBegin advertises a non-local covert server."""
        try:
            covert_domain = self.covert_domain_b.decode('ascii')
        except Exception:
            raise FusionError('badly encoded covert domain')
        if not tt.is_local_host(covert_domain) and (self.tor_host is None or self.tor_port is None):
            raise FusionError('Tor proxy required for remote CashTokenFusion covert server')
        return super().start_covert()

    def add_token_coins(self, coins, keypairs):
        """Add coins explicitly as {(prevout_hash, prevout_n): (pubkey, sats, tokens)}."""
        self.add_coins({outpoint: (pubkey, sats) for outpoint, (pubkey, sats, _amount) in coins.items()}, keypairs)
        self.token_amounts.update((outpoint, amount) for outpoint, (_pubkey, _sats, amount) in coins.items() if amount)

    def add_coins_from_wallet(self, wallet, password, coins):
        """Add plain coins and fungible-only coins of self.category; reject NFTs/other tokens/SLP."""
        coins = list(coins)
        amounts = {}
        for coin in coins:
            token_data = coin.get('token_data')
            if coin.get('slp_token'):
                raise FusionError('a coin with an SLP token cannot be fused')
            if token_data is not None:
                if (token_data.bitfield != token.Structure.HasAmount or token_data.id != self.category
                        or not 1 <= token_data.amount <= tt.MAX_TOKEN_AMOUNT):
                    raise FusionError('a coin carries tokens that this fusion is not for')
                amounts[coin['prevout_hash'], coin['prevout_n']] = token_data.amount
        super().add_coins_from_wallet(wallet, password, coins)
        self.token_amounts.update((outpoint, amount) for outpoint, amount in amounts.items() if outpoint in self.coins)

    def clear_coins(self):
        super().clear_coins()
        self.token_amounts.clear()
        self.chooser = None
        self.on_no_plan = None
        self._preplanned_allocation = None
        self._selection_provenance = None

    def _check_extra_coins_locked(self, wallet, coins, identities):
        """Revalidate token and external BCH address eligibility, co-location, and live provenance under wallet.lock."""
        if not hasattr(wallet, 'get_addr_utxo') or not hasattr(wallet, 'txo'):
            return
        token_addrs = set()
        bch_addrs = set()
        for op_str in coins:
            txid, n_str = op_str.rsplit(':', 1)
            n = int(n_str)
            txo_addrs = wallet.txo.get(txid)
            if not txo_addrs:
                continue
            for addr, outs in txo_addrs.items():
                if any(idx == n for idx, _v, _cb in outs):
                    if (txid, n) in self.token_amounts:
                        token_addrs.add(addr)
                    else:
                        bch_addrs.add(addr)
                    break
        prov = getattr(self, '_selection_provenance', None)
        if prov is not None and prov.get('wallet') is wallet:
            bch_addrs.update(prov.get('bch_addrs', ()))
        bch_addrs -= token_addrs

        frozen_addrs = getattr(wallet, 'frozen_addresses', ())
        perm_frozen = getattr(wallet, 'frozen_coins', ())
        is_immature_cb = getattr(wallet, 'is_coinbase_height_immature', None)
        mempool_height = (wallet.get_local_height() + 1
                          if (is_immature_cb is not None and hasattr(wallet, 'get_local_height')) else None)
        fuse_cb = bool(Conf(wallet).autofuse_coinbase) if hasattr(wallet, 'storage') else False

        allowed_coloc = (prov.get('allowed_coloc_bch', frozenset())
                         if (prov is not None and prov.get('wallet') is wallet) else frozenset())
        for addr in token_addrs:
            for u in wallet.get_addr_utxo(addr).values():
                u_str = f"{u['prevout_hash']}:{u['prevout_n']}"
                if u_str in coins:
                    # Enforce live mature-coinbase preference consistently for selected co-located BCH too.
                    if u.get('coinbase'):
                        if not fuse_cb or (is_immature_cb is not None and mempool_height is not None
                                           and is_immature_cb(u['height'], mempool_height)):
                            raise FusionError(f"ineligible coinbase on token input address: {u_str}")
                    continue
                td = u.get('token_data')
                if u_str in allowed_coloc:
                    if (td is not None or u.get('slp_token') or u.get('height', 0) <= 0
                            or (u['prevout_hash'], u['prevout_n']) in identities):
                        raise FusionError(f"unexpected change to skipped co-located coin: {u_str}")
                    continue
                if u.get('is_frozen_coin'):
                    # Frozen dust, NFTs, and foreign tokens may stay behind, but a frozen
                    # same-category fungible coin breaks atomic same-category address grouping.
                    if td is not None and td.bitfield == token.Structure.HasAmount and td.id == self.category:
                        raise FusionError(f"frozen same-category token on input address: {u_str}")
                    continue
                # Any other unfrozen UTXO now on this token address (new same-category FT, new
                # spendable BCH, foreign token, NFT, unconfirmed, SLP, or identity) invalidates
                # the atomic address selection.
                raise FusionError(f"new co-located coin on token input address: {u_str}")

        # Revalidate external BCH funding addresses against select_coins() eligibility rules:
        # no newly arrived token/SLP/NFT/identity/unconfirmed/frozen/unselected coin may share
        # an external BCH funding address (and total address UTXOs must remain <= 3).
        for addr in bch_addrs:
            if addr in frozen_addrs:
                raise FusionError(f"external BCH input address frozen: {addr}")
            acoins = list(wallet.get_addr_utxo(addr).values())
            if not acoins or len(acoins) > 3:
                raise FusionError(f"external BCH input address no longer eligible: {addr}")
            for u in acoins:
                u_str = f"{u['prevout_hash']}:{u['prevout_n']}"
                if u_str not in coins:
                    raise FusionError(f"new co-located coin on external BCH input address: {u_str}")
                if u.get('token_data') is not None:
                    raise FusionError(f"token coin on external BCH input address: {u_str}")
                if u.get('slp_token') is not None:
                    raise FusionError(f"SLP coin on external BCH input address: {u_str}")
                if u_str in perm_frozen:
                    raise FusionError(f"frozen coin on external BCH input address: {u_str}")
                if (u['prevout_hash'], u['prevout_n']) in identities:
                    raise FusionError(f"token identity on external BCH input address: {u_str}")
                if u.get('height', 1) <= 0:
                    raise FusionError(f"unconfirmed coin on external BCH input address: {u_str}")
                if u.get('coinbase'):
                    if not fuse_cb or (is_immature_cb is not None and mempool_height is not None
                                       and is_immature_cb(u['height'], mempool_height)):
                        raise FusionError(f"ineligible coinbase on external BCH input address: {u_str}")

        if prov is not None and prov.get('wallet') is wallet:
            from . import token_wallet
            cur_prov_key = token_wallet._wallet_provenance_key(wallet)
            if cur_prov_key != prov['prov_key']:
                tf = prov['token_fusing']
                target = token_wallet.get_fuse_depth(wallet)
                live_tok_coins = []
                live_bch_coins = []
                for addr in prov['all_addrs']:
                    for u in wallet.get_addr_utxo(addr).values():
                        op = (u['prevout_hash'], u['prevout_n'])
                        if op in prov['token_ops']:
                            live_tok_coins.append(u)
                        elif op in prov['bch_ops']:
                            live_bch_coins.append(u)
                if len(live_tok_coins) != len(prov['token_ops']) or len(live_bch_coins) != len(prov['bch_ops']):
                    raise FusionError('selected inputs changed during wait')
                tok_depths = {tf._coin_depth(wallet, c, target) for c in live_tok_coins}
                if len(tok_depths) != 1:
                    raise FusionError('token input fusion depths diverged during wait')
                live_depth = next(iter(tok_depths))
                if live_depth >= target:
                    raise FusionError('selected token coins already reached target fusion depth')
                if live_depth > 0 and allowed_coloc:
                    raise FusionError('skipped co-located BCH not allowed above depth 0')
                if not tf._at_depth(wallet, live_bch_coins, live_depth):
                    raise FusionError('companion BCH depth no longer matches token fusion depth')
                live_fuz_txids = tf.fusion_txids_for(wallet, live_tok_coins)
                if live_fuz_txids:
                    tok_fuz_by_addr = {}
                    for c in live_tok_coins:
                        if c['prevout_hash'] in live_fuz_txids:
                            tok_fuz_by_addr.setdefault(c['prevout_hash'], set()).add(c['address'])
                    if any(len(a_set) > 1 for a_set in tok_fuz_by_addr.values()):
                        raise FusionError('selected token coins share a newly recognized prior fusion')
                    bch_txids = {c['prevout_hash'] for c in live_bch_coins}
                    if bch_txids & live_fuz_txids:
                        raise FusionError('companion BCH shares a newly recognized prior fusion with tokens')
                prov['prov_key'] = cur_prov_key

    def start(self, inactive_timeout=None):
        self.inactive_time_limit = None if inactive_timeout is None else time.monotonic() + inactive_timeout
        assert self.coins or self.chooser is not None
        self._begin_server_request()
        threading.Thread.start(self)

    def notify_server_status(self, b, tup=()):
        token_fusing = getattr(self.strong_plugin, 'token_fusing', None)
        if token_fusing is None:
            super().notify_server_status(b, tup)
        else:
            token_fusing.notify_server_status(
                b, tup, server=(self.server_host, self.server_port, self.server_ssl),
                req_seq=getattr(self, '_server_req_seq', None))

    def notify_donation_address(self, address):
        pass  # plugin.remote_donation_address belongs to the alpha13 server

    def tx_label_prefix(self):
        return f"CashTokenFusion ({resolve_token_name(self.strong_plugin, self.target_wallet, self.category)})"

    def greet(self):
        if getattr(self, '_server_req_seq', None) is None:
            self._begin_server_request()
        super().greet()
        by_key, wildcard_tiers, bch_tiers = _validate_server_hello(self.server_hello)
        self.available_tiers = bch_tiers
        token_tiers = {q: t for (cat, q), t in by_key.items() if cat == self.category}
        if not token_tiers and wildcard_tiers:
            token_tiers = {q: tt.materialize_token_tier(t, self.category) for q, t in wildcard_tiers.items()}
        self.token_tiers = token_tiers
        strong_plugin = self.strong_plugin
        token_fusing = getattr(strong_plugin, 'token_fusing', None)
        if token_fusing is not None:
            grouped = _group_validated_tiers(by_key, wildcard_tiers)
            updated_ver = token_fusing.update_server_tiers(
                (self.server_host, self.server_port, self.server_ssl),
                get_current_genesis_hash(),
                grouped,
                params_key=(self.num_components, self.component_feerate,
                            self.min_excess_fee, self.max_excess_fee, self.available_tiers),
                req_seq=getattr(self, '_server_req_seq', None),
            )
            self._tiers_ver_at_greet = -1 if updated_ver is None else updated_ver

    def choose_coins(self):
        chooser, self.chooser = self.chooser, None
        if chooser is not None:
            chooser(self, dict(self.token_tiers))
        if not self.token_tiers:
            raise FusionError('this server does not support this token')

    def plan_outputs(self, token_tier, rng, randbelow=secrets.randbelow):
        """Return {BCH_tier: TokenTierPlan} for every feasible BCH tier under `token_tier`."""
        plans, feasible = plan_token_tier_outputs(
            self.category, self.coins, self.token_amounts, token_tier,
            available_tiers=self.available_tiers,
            num_components=self.num_components,
            component_feerate=self.component_feerate,
            min_excess_fee=self.min_excess_fee,
            max_excess_fee=self.max_excess_fee,
            rng=rng,
            randbelow=randbelow,
        )
        if feasible:
            self._plan_had_feasible_tier = True
        return plans

    def allocate_outputs(self):
        assert self.status[0] in ('setup', 'connecting')
        self.inputs = tuple(self.coins.items())
        if not self.token_amounts:
            raise FusionError('No token coins to fuse')
        if len(self.token_amounts) > tt.MAX_OWN_TOKEN_INPUTS:
            raise FusionError('Too many token coins (%d > %d)' % (len(self.token_amounts), tt.MAX_OWN_TOKEN_INPUTS))

        plannable_tiers = plannable_token_tiers(self.token_tiers, self.min_excess_fee, self.max_excess_fee)
        preplanned, self._preplanned_allocation = getattr(self, '_preplanned_allocation', None), None
        if (preplanned is not None
                and type(self).plan_outputs is _DEFAULT_PLAN_OUTPUTS
                and 'plan_outputs' not in self.__dict__):
            p_key, p_plans, p_quanta, p_tiers = preplanned
            cur_key = (
                self.category,
                frozenset((op, (len(pk), sats)) for op, (pk, sats) in self.coins.items()),
                frozenset(self.token_amounts.items()),
                tuple((q, t.SerializeToString()) for q, t in sorted(plannable_tiers.items())),
                tuple(sorted(self.available_tiers)),
                self.num_components,
                self.component_feerate,
                self.min_excess_fee,
                self.max_excess_fee,
            )
            if p_key == cur_key and p_plans:
                self._plan_had_feasible_tier = True
                self.token_tier_quanta = list(p_quanta)
                self.bch_tiers = list(p_tiers)
                self.plans = dict(p_plans)
                self.print_error(f"Possible CashTokenFusion pools: {sorted(self.plans)}")
                self.on_no_plan = None
                self.safety_sum_in = sum(sats for _pubkey, sats in self.coins.values())
                self.safety_token_sum = sum(self.token_amounts.values())
                return

        rng = Random()
        rng.seed(secrets.token_bytes(32))

        self._plan_had_feasible_tier = False

        def _plan_tier(tier):
            return self.plan_outputs(tier, rng), self._plan_had_feasible_tier

        self.plans, self.token_tier_quanta, self.bch_tiers, feasible = plan_token_coins(
            self.category, self.coins, self.token_amounts, self.token_tiers,
            available_tiers=self.available_tiers,
            num_components=self.num_components,
            component_feerate=self.component_feerate,
            min_excess_fee=self.min_excess_fee,
            max_excess_fee=self.max_excess_fee,
            rng=rng,
            plan_tier_fn=_plan_tier,
        )
        if feasible:
            self._plan_had_feasible_tier = True
        self.print_error(f"Possible CashTokenFusion pools: {sorted(self.plans)}")
        on_no_plan, self.on_no_plan = self.on_no_plan, None
        if not self.plans and not self._plan_had_feasible_tier and on_no_plan is not None:
            on_no_plan()

        self.safety_sum_in = sum(sats for _pubkey, sats in self.coins.values())
        self.safety_token_sum = sum(self.token_amounts.values())

    def register_and_wait(self):
        if not self.plans:
            raise FusionError('No outputs available for this CashTokenFusion round (the selected coins do not fit).')
        registered = set(self.plans)
        self.print_error(f'registering for CashTokenFusion pools: {sorted(registered)}')

        # Limit to 1 player per wallet per CashTokenFusion round across Tor exits using a
        # high-entropy private secret completely independent of plain CashFusion's wallet.cashfusion_tag.
        server_key = (self.server_host, self.server_port, self.server_ssl)
        tags = [token_pb.JoinPools.PoolTag(
            id=_wallet_token_tag(wallet, self.protocol_version, server_key, self.category),
            limit=1, no_ip=True)
            for wallet in self.source_wallet_info]

        self.check_stop(running=False)
        self.check_coins()
        self.send(token_pb.JoinPools(tiers=self.bch_tiers, tags=tags, token_tier_category=self.category,
                                     token_tier_quanta=self.token_tier_quanta))
        self.status = ('waiting', 'Registered for CashTokenFusion')

        hard_wait_limit = None if self.inactive_time_limit is None else self.inactive_time_limit + HARD_WAIT_GRACE
        while True:
            msg = self.recv('tierstatusupdate', 'fusionbegin', timeout=10)
            if isinstance(msg, token_pb.FusionBegin):
                break
            self.check_stop(running=False)
            self.check_coins()
            if msg.statuses:
                raise FusionError('server reported status on a non-CashTokenFusion pool')
            text, starting_in = describe_pools(msg.token_tier_statuses, registered)
            now = time.monotonic()
            if hard_wait_limit is not None and now > hard_wait_limit:
                raise FusionError('stopping due to waiting timeout')
            if starting_in is None and self.inactive_time_limit is not None and now > self.inactive_time_limit:
                raise FusionError('stopping due to inactivity')
            self.status = ('waiting', text)

        self._begin_running('Preparing CashTokenFusion round')
        self.check_coins()
        self.t_fusionbegin = time.monotonic()
        clock_mismatch = msg.server_time - time.time()
        if abs(clock_mismatch) > Protocol.MAX_CLOCK_DISCREPANCY:
            raise FusionError(f"Clock mismatch too large: {clock_mismatch:+.3f}.")

        if not msg.HasField('token_tier'):
            raise FusionError('the server started a round without CashTokenFusion parameters')
        token_tier = msg.token_tier
        if self.token_tiers.get(token_tier.quantum) != token_tier:
            raise FusionError('the server started a round with unannounced CashTokenFusion parameters')
        if (msg.tier, token_tier.quantum) not in self.plans:
            raise FusionError('the server started a fusion in a pool I did not register for')

        self.tier = msg.tier
        self.token_tier = token_tier
        self.covert_domain_b = msg.covert_domain
        self.covert_port = msg.covert_port
        self.covert_ssl = msg.covert_ssl
        self.begin_time = msg.server_time
        self.last_hash = tt.calc_initial_hash(self.protocol_version, self.tier, msg.covert_domain, msg.covert_port,
                                              msg.covert_ssl, msg.server_time, token_tier)

        plan = self.plans[self.tier, token_tier.quantum]
        token_amounts = plan.fused + plan.remainders
        out_addrs = self.target_wallet.reserve_change_addresses(len(plan.plain) + len(token_amounts), temporary=True)
        self.reserved_addresses = out_addrs
        self.outputs = list(zip(plan.plain + (token_tier.output_value,) * len(token_amounts), out_addrs))
        self.output_tokens = [0] * len(plan.plain) + list(token_amounts)
        if len(self.outputs) != len(self.output_tokens):
            raise FusionError('the wallet could not provide enough addresses')
        self.safety_excess_fee = plan.excess_fee
        self.print_error(f"starting fusion rounds at tier {self.tier}, quantum {token_tier.quantum}: "
                         f"{len(self.inputs)} inputs, {len(plan.plain)} plain outputs and {len(token_amounts)} token "
                         f"outputs")

    def funds_recheck(self):
        feerate = self.component_feerate
        token_tier = self.token_tier
        input_fees = sum(component_fee(size_of_input(pubkey), feerate) for _outpoint, (pubkey, _sats) in self.inputs)
        output_fees = sum(token_output_fee(self.category, amount, feerate) if amount else component_fee(34, feerate)
                          for amount in self.output_tokens)
        sum_in = sum(sats for _outpoint, (_pubkey, sats) in self.inputs)
        sum_out = sum(sats for sats, _addr in self.outputs)
        total_fee = sum_in - sum_out
        excess_fee = total_fee - input_fees - output_fees
        token_in = sum(self.token_amounts.get(outpoint, 0) for outpoint, _coin in self.inputs)
        token_out = sum(self.output_tokens)
        safeties = (
            sum_in == self.safety_sum_in,
            excess_fee == self.safety_excess_fee,
            excess_fee <= MAX_EXCESS_FEE,
            total_fee <= MAX_FEE,
            token_in == self.safety_token_sum,
            token_out == token_in,
            len(self.output_tokens) == len(self.outputs),
            all(sats == token_tier.output_value for (sats, _addr), amount in zip(self.outputs, self.output_tokens)
                if amount),
        )
        if not all(safeties):
            raise RuntimeError(f"(BUG!) Funds re-check failed -- aborting for safety. {safeties}")
        return sum_in, total_fee, excess_fee

    def gen_components(self, num_blanks):
        inputs = [(outpoint, (pubkey, sats, self.token_amounts.get(outpoint, 0)))
                  for outpoint, (pubkey, sats) in self.inputs]
        outputs = [(sats, addr, amount) for (sats, addr), amount in zip(self.outputs, self.output_tokens)]
        return tt.gen_components(num_blanks, inputs, outputs, self.component_feerate, self.token_tier)

    def check_commitments(self, all_commitments, mycommitments):
        tt.check_commitments_count(len(all_commitments), len(mycommitments))

    def check_components(self, all_components, mycomponents, all_commitments):
        tt.check_before_signing(all_components, mycomponents, self.token_tier, len(all_commitments),
                                component_feerate=self.component_feerate, min_excess_fee=self.min_excess_fee,
                                my_excess_fee=getattr(self, 'safety_excess_fee', None))

    def check_components_for_blame(self, all_components, mycomponents, all_commitments):
        tt.check_before_blame(all_components, mycomponents, self.token_tier, len(all_commitments))

    def find_duplicate_outpoints(self, all_components):
        return tt.find_duplicate_input_outpoints(all_components)

    def tx_from_components(self, all_components, session_hash):
        return tt.tx_from_components(all_components, session_hash, self.token_tier)

    def tx_sighash(self, tx, i):
        return tt.tx_sighash(tx, i, self.token_tier)

    def tx_sighash_type(self):
        return tt.sighash_type(self.token_tier)

    def validate_proof(self, proofblob, commitment, all_components, bad_components):
        return tt.validate_proof_internal(proofblob, commitment, all_components, bad_components,
                                          self.component_feerate, self.token_tier)

    def check_input(self, inpcomp, timeout=5):
        tt.check_input_electrumx(self.network, inpcomp, timeout=timeout)


_DEFAULT_PLAN_OUTPUTS = TokenFusion.plan_outputs
