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
"""CashTokenFusion protocol rules shared by token_server.py and token_client.py.

Token amounts ride in the existing Pedersen commitment (`component_contrib`)
shifted left by TOKEN_SHIFT bits so alpha13's unchanged sum checks also prove
token conservation.
"""

import ipaddress
import math
import re
import time
from collections import namedtuple

from electroncash import token
from electroncash.address import Address, ScriptOutput, hash160, OpCodes
from electroncash.bitcoin import int_to_bytes, var_int_bytes
from electroncash.transaction import Transaction, TYPE_SCRIPT, TYPE_ADDRESS, get_address_from_output_script
import electroncash.schnorr as schnorr

from . import fusion_token_pb2 as pb
from .fusion import commit_components
from .protocol import Protocol
from .util import (FusionError, sha256, size_of_input, size_of_output, component_fee, dust_limit, listhash)
from .validation import (ValidationError, check, check_proof_commitment, proof_component, proto_strict_parse,
                         USE_OLD_API)
if not USE_OLD_API:
    from google.protobuf.unknown_fields import UnknownFieldSet

for _msg_cls in (pb.ClientMessage, pb.ServerMessage):
    _msg_cls._messagedescriptor_names = {
        d.message_type: n for n, d in _msg_cls.DESCRIPTOR.fields_by_name.items()}

VERSION = b'alpha13-token1'
TOKEN_FUSE_ID = b'FUZ\x01'
SIGHASH_ALL = 0x41
SIGHASH_ALL_UTXOS = 0x61

# Packed Pedersen amount: bch + (token << TOKEN_SHIFT). Since |bch| < 2**65 and
# |token| < 2**63, sums of realistic component counts never carry across parts.
TOKEN_SHIFT = 96

MAX_MONEY = 21_000_000 * 10**8
MAX_TOKEN_AMOUNT = 2**63 - 1
MAX_STANDARD_TX_SIZE = 100_000
WILDCARD_CATEGORY = bytes(32)   # ServerHello template meaning "any fungible category"
WILDCARD_HEX = WILDCARD_CATEGORY.hex()
MIN_TOKEN_TIER_INPUT_VALUE = 546
MAX_TOKEN_TIER_OUTPUT_VALUE = 2000
MAX_TOKEN_TIER_INPUT_SPREAD = 1500
MIN_COMPONENT_FEERATE = 1000
MAX_TOKEN_COMPONENT_FEERATE = 2000
QUANTUM_PUSH_LEN = 8
MAX_COMPONENT_SIZE = 256        # max valid component is 201 bytes
MIN_NUM_COMPONENTS = 17
MAX_NUM_COMPONENTS = 40
MAX_COVERT_MESSAGE_SIZE = 400   # max valid covert message is 360 bytes
MAX_COVERT_FRAME_SIZE = MAX_COVERT_MESSAGE_SIZE + 3

# Client-enforced anonymity floors (independent of server claims).
MIN_PLAYERS = 6
MAX_PLAYERS = 25
MIN_TOKEN_TIER_FLOOR_TOKEN_INPUTS = 6
MIN_TOKEN_TIER_FLOOR_FUSED_OUTPUTS = 12
MAX_OWN_TOKEN_INPUTS = 2
MAX_OWN_FUSED_OUTPUTS = 5
MAX_TOKEN_TIER_FLOOR_TOKEN_INPUTS = MAX_PLAYERS * MAX_OWN_TOKEN_INPUTS
MAX_TOKEN_TIER_FLOOR_FUSED_OUTPUTS = MAX_PLAYERS * MAX_OWN_FUSED_OUTPUTS
MIN_FOREIGN_INPUTS = 5
MIN_FOREIGN_OUTPUTS = 5
MIN_FOREIGN_TOKEN_INPUTS = MIN_TOKEN_TIER_FLOOR_TOKEN_INPUTS - MAX_OWN_TOKEN_INPUTS
MIN_FOREIGN_FUSED_OUTPUTS = MIN_TOKEN_TIER_FLOOR_FUSED_OUTPUTS - MAX_OWN_FUSED_OUTPUTS
MIN_BLAME_FOREIGN_PLAYERS = 3

# Client-enforced ServerHello sanity caps (bounds CPU, memory, and UI work).
MAX_SERVER_BCH_TIERS = 100
MAX_SERVER_TOKEN_TIERS = 256
MAX_SERVER_TOKEN_CATEGORIES = 128
MAX_QUANTA_PER_CATEGORY = 16
MAX_SELECTED_QUANTA = 8

LISTUNSPENT_TOKEN_FILTER = 'include_tokens'
_MIN_TOKEN_TIER_OUTPUT_VALUE = None


def fungible(category, amount):
    """Fungible-only token.OutputData for `category` (32 bytes, tx order)."""
    return token.OutputData(id=bytes(category), amount=amount, bitfield=token.Structure.HasAmount)


def full_script(out):
    """OutputComponent locking bytecode, including any token prefix."""
    if out.HasField('token'):
        return token.wrap_spk(fungible(out.token.category, out.token.amount), out.scriptpubkey)
    return out.scriptpubkey


def token_dust(scriptpubkey, category, amount):
    """Relay dust threshold of a token output (matching wallet.calc_dust)."""
    wrapped = token.wrap_spk(fungible(category, amount), scriptpubkey)
    return 3 * (148 + size_of_output(wrapped))


def min_token_tier_output_value():
    """Dust threshold of the largest admissible token output (P2SH32 + 9-byte amount)."""
    global _MIN_TOKEN_TIER_OUTPUT_VALUE
    if _MIN_TOKEN_TIER_OUTPUT_VALUE is None:
        p2sh32 = Address.from_P2SH_hash(bytes(32)).to_script()
        _MIN_TOKEN_TIER_OUTPUT_VALUE = token_dust(p2sh32, bytes(32), MAX_TOKEN_AMOUNT)
    return _MIN_TOKEN_TIER_OUTPUT_VALUE


def component_bch_contrib(component, feerate):
    """Plain satoshi contribution of one component (after component fee)."""
    ctype = component.WhichOneof('component')
    if ctype == 'input':
        inp = component.input
        return inp.amount - component_fee(size_of_input(inp.pubkey), feerate)
    if ctype == 'output':
        out = component.output
        return -out.amount - component_fee(size_of_output(full_script(out)), feerate)
    return 0


def component_contrib(component, feerate):
    """Packed BCH + (token << TOKEN_SHIFT) contribution; token output fee covers prefix."""
    ctype = component.WhichOneof('component')
    if ctype not in ('input', 'output'):
        return 0
    inner = getattr(component, ctype)
    tok = inner.token.amount if inner.HasField('token') else 0
    if ctype == 'output':
        tok = -tok
    return component_bch_contrib(component, feerate) + (tok << TOKEN_SHIFT)


def is_local_host(host):
    h = (host or '').strip().lower()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    if h == 'localhost':
        return True
    try:
        addr = ipaddress.ip_address(h.split('%')[0])
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except ValueError:
        return False


def is_wildcard_category(category):
    """True iff `category` is the all-zero ServerHello wildcard template category."""
    return bytes(category) == WILDCARD_CATEGORY


def check_token_tier(token_tier, allow_wildcard=False):
    """Validate pb.TokenTier parameters on both server startup and client greet."""
    check(len(token_tier.category) == 32, "bad category")
    if not allow_wildcard:
        check(token_tier.category != WILDCARD_CATEGORY, "bad category")
    check(token_tier.quantum >= 1, "bad quantum")
    check(token_tier.max_units >= 1, "bad max_units")
    check(token_tier.quantum * token_tier.max_units <= MAX_TOKEN_AMOUNT,
          "token amounts exceed the maximum token amount")
    check(min_token_tier_output_value() <= token_tier.output_value <= MAX_TOKEN_TIER_OUTPUT_VALUE,
          "bad output value")
    # Range must be bounded and contain output_value so fused coins remain re-fusable
    # without letting a malicious server break sat uniformity.
    check(MIN_TOKEN_TIER_INPUT_VALUE <= token_tier.min_input_value <= token_tier.output_value
          <= token_tier.max_input_value <= MAX_TOKEN_TIER_OUTPUT_VALUE
          and token_tier.max_input_value - token_tier.min_input_value <= MAX_TOKEN_TIER_INPUT_SPREAD,
          "bad input value range")
    max_fused_floor = min(MAX_TOKEN_TIER_FLOOR_FUSED_OUTPUTS, MAX_PLAYERS * max_safe_units(token_tier))
    check(MIN_TOKEN_TIER_FLOOR_TOKEN_INPUTS <= token_tier.min_token_inputs <= MAX_TOKEN_TIER_FLOOR_TOKEN_INPUTS
          and MIN_TOKEN_TIER_FLOOR_FUSED_OUTPUTS <= token_tier.min_fused_outputs <= max_fused_floor,
          "bad CashTokenFusion floors")
    check(token_tier.min_token_inputs * token_tier.quantum <= MAX_TOKEN_AMOUNT
          and token_tier.min_fused_outputs * token_tier.quantum <= MAX_TOKEN_AMOUNT,
          "CashTokenFusion floors exceed the maximum token supply")


def validate_token_tiers(token_tiers, err_cls=FusionError, wrap_tier_err=False):
    """Validate a collection of TokenTier messages against count/duplicate/category/quanta caps.

    Returns (by_cat_quantum, wildcard_by_quantum).
    """
    tiers = list(token_tiers)
    if len(tiers) > MAX_SERVER_TOKEN_TIERS:
        raise err_cls('too many CashTokenFusion tiers')
    by_key, wildcard, quanta_per_cat = {}, {}, {}
    for tier in tiers:
        try:
            check_token_tier(tier, allow_wildcard=True)
        except ValidationError as e:
            if wrap_tier_err:
                raise err_cls(e.args[0]) from None
            raise
        if is_wildcard_category(tier.category):
            if tier.quantum in wildcard:
                raise err_cls('duplicate CashTokenFusion category and quantum')
            wildcard[tier.quantum] = tier
            if len(wildcard) > MAX_QUANTA_PER_CATEGORY:
                raise err_cls('too many CashTokenFusion quanta for one category')
        else:
            key = (tier.category, tier.quantum)
            if key in by_key:
                raise err_cls('duplicate CashTokenFusion category and quantum')
            by_key[key] = tier
            cat_q = quanta_per_cat.get(tier.category, 0) + 1
            quanta_per_cat[tier.category] = cat_q
            if len(quanta_per_cat) > MAX_SERVER_TOKEN_CATEGORIES:
                raise err_cls('too many CashTokenFusion categories')
            if cat_q > MAX_QUANTA_PER_CATEGORY:
                raise err_cls('too many CashTokenFusion quanta for one category')
    return by_key, wildcard


def materialize_token_tier(template, category):
    """Clone a TokenTier template for a concrete 32-byte `category` and validate it."""
    concrete = pb.TokenTier()
    concrete.CopyFrom(template)
    concrete.category = bytes(category)
    check_token_tier(concrete)
    return concrete


def check_num_components(num_components):
    check(MIN_NUM_COMPONENTS <= num_components <= MAX_NUM_COMPONENTS, "bad config on server: num_components")


def token_tier_hash_items(token_tier):
    return [token_tier.category,
            token_tier.quantum.to_bytes(8, 'big'),
            token_tier.max_units.to_bytes(4, 'big'),
            token_tier.output_value.to_bytes(8, 'big'),
            token_tier.min_token_inputs.to_bytes(4, 'big'),
            token_tier.min_fused_outputs.to_bytes(4, 'big'),
            token_tier.min_input_value.to_bytes(8, 'big'),
            token_tier.max_input_value.to_bytes(8, 'big')]


def calc_initial_hash(version, tier, covert_domain_b, covert_port, covert_ssl, begin_time, token_tier=None):
    items = [b'Cash Fusion Session',
             version,
             tier.to_bytes(8, 'big'),
             covert_domain_b,
             covert_port.to_bytes(4, 'big'),
             b'\x01' if covert_ssl else b'\0',
             begin_time.to_bytes(8, 'big')]
    if token_tier is not None:
        items.append(b'CashTokenFusion')
        items.extend(token_tier_hash_items(token_tier))
    return listhash(items)


def is_fused_amount(amount, quantum, max_units=None):
    """True iff `amount` is a positive whole multiple of `quantum` (and <= max_units)."""
    if amount < quantum or amount % quantum:
        return False
    return max_units is None or amount // quantum <= max_units


def check_token(td, token_tier):
    check(token_tier is not None, "token data outside a CashTokenFusion round")
    check(td.category == token_tier.category, "wrong token category")
    check(1 <= td.amount <= MAX_TOKEN_AMOUNT, "bad token amount")


def check_token_input(inp, token_tier):
    check_token(inp.token, token_tier)
    check(inp.token.amount >= token_tier.quantum, "token input below quantum")
    check(token_tier.min_input_value <= inp.amount <= token_tier.max_input_value, "token input value out of range")


def check_token_output(out, token_tier):
    check_token(out.token, token_tier)
    check(out.amount == token_tier.output_value, "token output must carry the fixed satoshi value")
    check(out.token.amount < token_tier.quantum or is_fused_amount(out.token.amount, token_tier.quantum,
                                                                   token_tier.max_units),
          "token amount not allowed for this quantum")


def _check_no_unknown_fields(msg):
    check(not (msg.UnknownFields() if USE_OLD_API else len(UnknownFieldSet(msg))), "has extra fields")


def strict_parse_component(blob):
    """Parse Component with size cap and strict unknown-field checks at all nesting levels."""
    check(len(blob) <= MAX_COMPONENT_SIZE, "component too long")
    cmsg = proto_strict_parse(pb.Component(), blob)
    ctype = cmsg.WhichOneof('component')
    if ctype is not None:
        inner = getattr(cmsg, ctype)
        _check_no_unknown_fields(inner)
        if ctype != 'blank' and inner.HasField('token'):
            _check_no_unknown_fields(inner.token)
    return cmsg


_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def _is_valid_secp256k1_pubkey(pub):
    """Strict secp256k1 point check: valid 33B compressed or 65B uncompressed on-curve point."""
    if not isinstance(pub, (bytes, bytearray)):
        return False
    p = _SECP256K1_P
    n = len(pub)
    if n == 33 and pub[0] in (2, 3):
        x = int.from_bytes(pub[1:], 'big')
        if not 0 <= x < p:
            return False
        y2 = (pow(x, 3, p) + 7) % p
        if y2 == 0:
            return False
        y = pow(y2, (p + 1) // 4, p)
        return (y * y) % p == y2
    if n == 65 and pub[0] == 4:
        x = int.from_bytes(pub[1:33], 'big')
        y = int.from_bytes(pub[33:], 'big')
        if not (0 <= x < p and 0 <= y < p):
            return False
        return (y * y) % p == (pow(x, 3, p) + 7) % p
    return False


def check_component(cmsg, token_tier):
    """Validate per-component rules and return the component's sort key."""
    check(len(cmsg.salt_commitment) == 32, "bad salt commitment")
    ctype = cmsg.WhichOneof('component')
    if ctype == 'input':
        inp = cmsg.input
        check(len(inp.prev_txid) == 32, "bad txid")
        check(_is_valid_secp256k1_pubkey(inp.pubkey), "bad pubkey")
        check(inp.amount <= MAX_MONEY, "amount out of range")
        if inp.HasField('token'):
            check_token_input(inp, token_tier)
        return ('i', inp.prev_txid[::-1], inp.prev_index, cmsg.salt_commitment)
    elif ctype == 'output':
        out = cmsg.output
        atype, _addr = get_address_from_output_script(out.scriptpubkey)
        check(atype == TYPE_ADDRESS, "output is not address")
        check(out.amount <= MAX_MONEY, "amount out of range")
        if out.HasField('token'):
            check_token_output(out, token_tier)
        else:
            check(out.amount >= dust_limit(len(out.scriptpubkey)), "dust output")
        return ('o', out.amount, full_script(out), cmsg.salt_commitment)
    elif ctype == 'blank':
        return ('b', cmsg.salt_commitment)
    raise ValidationError('missing component details')


def check_covert_component(msg, round_pubkey, component_feerate, token_tier=None):
    """Validate one covert component submission and return (sort_key, packed_contrib)."""
    if token_tier is not None:
        check_token_tier(token_tier)
    check(msg.ByteSize() <= MAX_COVERT_MESSAGE_SIZE, "covert message too long")
    check(len(msg.component) <= MAX_COMPONENT_SIZE, "component too long")
    message_hash = sha256(msg.component)
    check(len(msg.signature) == 64, "bad message signature")
    check(schnorr.verify(round_pubkey, msg.signature, message_hash), "bad message signature")

    cmsg = strict_parse_component(msg.component)
    sort_key = check_component(cmsg, token_tier)
    return sort_key, component_contrib(cmsg, component_feerate)


def limit_covert_frames(connection):
    """Lower MAX_MSG_LENGTH on a covert connection before reading its first frame."""
    connection.MAX_MSG_LENGTH = MAX_COVERT_FRAME_SIZE


TokenTierSummary = namedtuple('TokenTierSummary', 'token_in token_out token_inputs fused_outputs remainder_outputs '
                              'inputs outputs bch_in bch_out', defaults=(0, 0))


def summarize_components(all_components, token_tier, check_unique_inputs=False, feerate=None):
    """Strictly validate every component in `all_components` and summarize totals/counts."""
    if token_tier is not None:
        check_token_tier(token_tier)
    token_in = token_out = n_in = n_fused = n_rem = inputs = outputs = bch_contrib = bch_in = bch_out = 0
    seen_outpoints = set() if check_unique_inputs else None
    for compser in all_components:
        comp = strict_parse_component(compser)
        check_component(comp, token_tier)
        if feerate is not None:
            bch_contrib += component_bch_contrib(comp, feerate)
        ctype = comp.WhichOneof('component')
        if ctype == 'input':
            if seen_outpoints is not None:
                outpoint = (comp.input.prev_txid, comp.input.prev_index)
                if outpoint in seen_outpoints:
                    raise FusionError('Server component list includes duplicate inputs.')
                seen_outpoints.add(outpoint)
            inputs += 1
            bch_in += comp.input.amount
            if comp.input.HasField('token'):
                token_in += comp.input.token.amount
                n_in += 1
        elif ctype == 'output':
            outputs += 1
            bch_out += comp.output.amount
            if comp.output.HasField('token'):
                token_out += comp.output.token.amount
                if comp.output.token.amount < token_tier.quantum:
                    n_rem += 1
                else:
                    n_fused += 1
    summary = TokenTierSummary(token_in, token_out, n_in, n_fused, n_rem, inputs, outputs, bch_in, bch_out)
    return (summary, bch_contrib) if feerate is not None else summary


def duplicate_input_outpoint_counts(all_components):
    """Return {(prev_txid, prev_index): count} for every input outpoint appearing > 1 time."""
    counts = {}
    for compser in all_components:
        try:
            comp = strict_parse_component(compser)
        except ValidationError:
            continue
        if comp.WhichOneof('component') == 'input':
            op = (comp.input.prev_txid, comp.input.prev_index)
            counts[op] = counts.get(op, 0) + 1
    return {op: cnt for op, cnt in counts.items() if cnt > 1}


def find_duplicate_input_outpoints(all_components):
    """Return set of (prev_txid, prev_index) appearing more than once in `all_components`."""
    return set(duplicate_input_outpoint_counts(all_components))


def round_floor_ok(summary, token_tier, num_players=None):
    req_inputs = token_tier.min_token_inputs
    if num_players is not None:
        req_inputs = max(req_inputs, num_players)
    return (summary.token_inputs >= req_inputs
            and summary.fused_outputs >= token_tier.min_fused_outputs)


def check_commitments_count(num_commitments, my_count):
    """Verify total commitment count matches [MIN_PLAYERS, MAX_PLAYERS] equal-sized players."""
    if my_count <= 0 or num_commitments % my_count != 0:
        raise FusionError('Commitment count is not a multiple of player component count.')
    players = num_commitments // my_count
    if players < MIN_PLAYERS:
        raise FusionError('Too few players in this round.')
    if players > MAX_PLAYERS:
        raise FusionError('Too many players in this round.')


def _check_components_common(all_components, my_components, token_tier, num_commitments,
                             exact_count, check_unique_inputs, feerate=None):
    if token_tier is not None:
        check_token_tier(token_tier)
    if exact_count:
        if len(all_components) != num_commitments:
            raise FusionError('Component count does not match the commitments.')
    elif len(all_components) > num_commitments:
        raise FusionError('Server sent more components than commitments.')
    check_commitments_count(num_commitments, len(my_components))
    present = set(all_components)
    if len(present) != len(all_components):
        raise FusionError('Server component list includes duplicates.')
    if not all(c in present for c in my_components):
        raise FusionError('One or more of my components missing.')
    res = summarize_components(all_components, token_tier, check_unique_inputs=check_unique_inputs, feerate=feerate)
    summary, total_bch_contrib = res if feerate is not None else (res, 0)
    mine = summarize_components(my_components, token_tier)
    return summary, mine, total_bch_contrib


def check_before_blame(all_components, my_components, token_tier, num_commitments):
    """Client pre-blame sanity check when skip_signatures=True before revealing MyProofsList."""
    summary, mine, _ = _check_components_common(
        all_components, my_components, token_tier, num_commitments, exact_count=False, check_unique_inputs=False)
    if (len(all_components) - len(my_components) < MIN_BLAME_FOREIGN_PLAYERS * len(my_components)
            or summary.inputs - mine.inputs < MIN_BLAME_FOREIGN_PLAYERS):
        raise FusionError('Too few components from other players to enter blame.')
    return summary


def estimated_fusion_tx_size(all_components, token_tier=None):
    """Exact serialized byte size of the signed fusion transaction built from `all_components`."""
    if token_tier is not None:
        check_token_tier(token_tier)
    n_in = n_out = 0
    in_bytes = out_bytes = 0
    for compser in all_components:
        comp = strict_parse_component(compser)
        check_component(comp, token_tier)
        ctype = comp.WhichOneof('component')
        if ctype == 'input':
            n_in += 1
            in_bytes += size_of_input(comp.input.pubkey)
        elif ctype == 'output':
            n_out += 1
            out_bytes += size_of_output(full_script(comp.output))
    # Output 0 is OP_RETURN <4B fuse_id> <32B session_hash> [<8B BE quantum>].
    opreturn_script_len = 1 + 5 + 33 + (1 + QUANTUM_PUSH_LEN if token_tier is not None else 0)
    opreturn_out_bytes = size_of_output(bytes(opreturn_script_len))
    return (4 + len(var_int_bytes(n_in)) + in_bytes
            + len(var_int_bytes(n_out + 1)) + opreturn_out_bytes + out_bytes + 4)


def check_before_signing(all_components, my_components, token_tier, num_commitments,
                         component_feerate=None, min_excess_fee=None, my_excess_fee=None):
    """Client pre-sign verification of the server-shared component list."""
    summary, mine, total_bch_contrib = _check_components_common(
        all_components, my_components, token_tier, num_commitments,
        exact_count=True, check_unique_inputs=True, feerate=component_feerate)
    num_players = num_commitments // len(my_components)
    if (summary.inputs - mine.inputs < MIN_FOREIGN_INPUTS
            or summary.outputs - mine.outputs < MIN_FOREIGN_OUTPUTS):
        raise FusionError('Too few components from other players.')
    if summary.bch_in > MAX_MONEY or summary.bch_out > MAX_MONEY:
        raise FusionError('BCH total exceeds maximum money supply.')
    if token_tier is not None:
        if summary.token_in != summary.token_out:
            raise FusionError('Token inputs and outputs do not balance.')
        if summary.token_in > MAX_TOKEN_AMOUNT:
            raise FusionError('Token total exceeds maximum token supply.')
        if not round_floor_ok(summary, token_tier, num_players=num_players):
            raise FusionError('Too few token components for privacy.')
        req_foreign_inputs = max(
            MIN_FOREIGN_TOKEN_INPUTS,
            max(token_tier.min_token_inputs, num_players) - MAX_OWN_TOKEN_INPUTS,
        )
        if (summary.token_inputs - mine.token_inputs < req_foreign_inputs
                or summary.fused_outputs - mine.fused_outputs < MIN_FOREIGN_FUSED_OUTPUTS):
            raise FusionError('Too few token components from other players.')
    if estimated_fusion_tx_size(all_components, token_tier) > MAX_STANDARD_TX_SIZE:
        raise FusionError('Transaction exceeds standard size limit.')
    if component_feerate is not None:
        min_total_excess = (my_excess_fee or 0) + (num_players - 1) * (min_excess_fee or 0)
        if total_bch_contrib < min_total_excess:
            raise FusionError('Transaction fee contribution is below protocol minimum.')
    return summary


def tx_from_components(all_components, session_hash, token_tier=None):
    """Build unsigned fusion tx with token inputs/outputs and optional quantum OP_RETURN."""
    if token_tier is not None:
        check_token_tier(token_tier)
    input_indices = []
    assert len(session_hash) == 32
    fuse_id = TOKEN_FUSE_ID if token_tier is not None else Protocol.FUSE_ID
    assert len(fuse_id) == 4
    opreturn = bytes([OpCodes.OP_RETURN, 4, *fuse_id, 32]) + session_hash
    if token_tier is not None:
        opreturn += bytes([QUANTUM_PUSH_LEN]) + token_tier.quantum.to_bytes(QUANTUM_PUSH_LEN, 'big')
    inputs = []
    outputs = [(TYPE_SCRIPT, ScriptOutput(opreturn), 0)]
    token_datas = [None]
    for i, compser in enumerate(all_components):
        comp = strict_parse_component(compser)
        check_component(comp, token_tier)
        ctype = comp.WhichOneof('component')
        if ctype == 'input':
            inp = comp.input
            token_data = fungible(inp.token.category, inp.token.amount) if inp.HasField('token') else None
            inputs.append(dict(address=Address.from_P2PKH_hash(hash160(inp.pubkey)),
                               prevout_hash=inp.prev_txid[::-1].hex(),
                               prevout_n=inp.prev_index,
                               num_sig=1,
                               signatures=[None],
                               type='p2pkh',
                               x_pubkeys=[inp.pubkey.hex()],
                               pubkeys=[inp.pubkey.hex()],
                               sequence=0xffffffff,
                               token_data=token_data,
                               value=inp.amount))
            input_indices.append(i)
        elif ctype == 'output':
            out = comp.output
            _atype, addr = get_address_from_output_script(out.scriptpubkey)
            outputs.append((TYPE_ADDRESS, addr, out.amount))
            token_datas.append(fungible(out.token.category, out.token.amount) if out.HasField('token') else None)
    tx = Transaction.from_io(inputs, outputs, locktime=0, sign_schnorr=True, token_datas=token_datas)
    tx.version = 1
    return tx, input_indices


def sighash_type(token_tier=None):
    """Sighash byte for a fusion round: 0x61 (SIGHASH_ALL|UTXOS|FORKID) for token rounds, 0x41 for plain."""
    return SIGHASH_ALL_UTXOS if token_tier is not None else SIGHASH_ALL


def serialize_utxo_bytes(tx, txin):
    """Consensus CTxOut serialization of one spent input (value + compact_size + wrapped_spk)."""
    buf = bytearray(int_to_bytes(txin['value'], 8))
    spk = tx.pay_script_bytes(txin['address'])
    wspk = token.wrap_spk(txin.get('token_data'), spk)
    buf.extend(var_int_bytes(len(wspk)))
    buf.extend(wspk)
    return bytes(buf)


def calc_utxos_hash(tx, use_cache=True):
    """Double-SHA256 of consensus-encoded spent CTxOuts for SIGHASH_UTXOS (0x20)."""
    inputs = tx.inputs()
    meta = tuple((txin.get('value'), txin.get('address'), txin.get('token_data')) for txin in inputs)
    if use_cache:
        cached = getattr(tx, '_cached_sighash_utxos', None)
        if cached is not None and cached[0] == meta:
            return cached[1]
    digest = sha256(sha256(b''.join(serialize_utxo_bytes(tx, txin) for txin in inputs)))
    if use_cache:
        tx._cached_sighash_utxos = (meta, digest)
    return digest


def serialize_preimage_bytes(tx, i, nHashType=SIGHASH_ALL_UTXOS, use_cache=True):
    """BIP143 / CashTokens sighash preimage supporting 0x41 and 0x61 (SIGHASH_UTXOS)."""
    if (nHashType & 0xff) == SIGHASH_ALL:
        return tx.serialize_preimage_bytes(i, nHashType, use_cache=use_cache)
    if (nHashType & 0xff) != SIGHASH_ALL_UTXOS:
        raise ValueError(f'unsupported sighash type: 0x{nHashType:02x}')
    nVersion = int_to_bytes(tx.version, 4)
    hashPrevouts, hashSequence, hashOutputs = tx.calc_common_sighash(use_cache=use_cache)
    hashUtxos = calc_utxos_hash(tx, use_cache=use_cache)
    txin = tx.inputs()[i]
    outpoint = tx.serialize_outpoint_bytes(txin)
    input_token = txin.get('token_data')
    serInputToken = (token.PREFIX_BYTE + input_token.serialize()) if input_token is not None else b''
    preimage_script = bytes.fromhex(tx.get_preimage_script(txin))
    scriptCode = var_int_bytes(len(preimage_script)) + preimage_script
    amount = int_to_bytes(txin['value'], 8)
    nSequence = int_to_bytes(txin.get('sequence', 0xffffffff - 1), 4)
    nLocktime = int_to_bytes(tx.locktime, 4)
    return (nVersion + hashPrevouts + hashUtxos + hashSequence + outpoint + serInputToken
            + scriptCode + amount + nSequence + hashOutputs + nLocktime + int_to_bytes(nHashType, 4))


def tx_sighash(tx, i, token_tier=None, use_cache=True):
    """Compute input i's double-SHA256 sighash for a plain (0x41) or token (0x61) fusion."""
    return sha256(sha256(serialize_preimage_bytes(tx, i, sighash_type(token_tier), use_cache=use_cache)))


def parse_fusion_op_return(script):
    """Return (session_hash, quantum_or_None) for a fusion OP_RETURN, else None.

    Plain alpha13 fusions carry FUZ\\x00 with no quantum push; CashTokenFusion
    rounds carry FUZ\\x01 followed by an 8-byte big-endian positive quantum.
    """
    plain_head = bytes([OpCodes.OP_RETURN, 4, *Protocol.FUSE_ID, 32])
    token_head = bytes([OpCodes.OP_RETURN, 4, *TOKEN_FUSE_ID, 32])
    plain_len = len(plain_head) + 32
    if script.startswith(plain_head) and len(script) == plain_len:
        return script[len(plain_head):plain_len], None
    if (script.startswith(token_head) and len(script) == plain_len + 1 + QUANTUM_PUSH_LEN
            and script[plain_len] == QUANTUM_PUSH_LEN):
        quantum = int.from_bytes(script[plain_len + 1:], 'big')
        return (script[len(token_head):plain_len], quantum) if quantum >= 1 else None
    return None


def is_token_tier_coin(token_data, sats, token_tier):
    """True iff coin carries fungible-only tokens of `token_tier` (>= quantum) with sats in range."""
    return (token_data is not None
            and token_data.bitfield == token.Structure.HasAmount
            and token_data.id == token_tier.category
            and token_tier.quantum <= token_data.amount <= MAX_TOKEN_AMOUNT
            and token_tier.min_input_value <= sats <= token_tier.max_input_value)


def find_identity_outputs(transactions, known=()):
    """Return all (txid, 0) outpoints carrying genesis or forwarded BCMR token
    identities in `transactions`, including descendants of known identities."""
    spenders = {}
    todo = []
    for txid, tx in transactions.items():
        # Decode one copy at a time so the wallet's history stays serialized.
        if isinstance(tx, Transaction) and tx.is_memory_compact():
            tx = Transaction(tx.raw)
        genesis_capable = set()
        for inp in tx.inputs():
            if inp['prevout_n'] == 0:
                prev = inp['prevout_hash']
                spenders.setdefault(prev, []).append(txid)
                genesis_capable.add(prev)
        if any((prev, 0) in known for prev in genesis_capable):
            todo.append(txid)
        elif genesis_capable and any(td is not None and td.id_hex in genesis_capable for td in tx.token_datas()):
            todo.append(txid)
    found = set()
    while todo:
        txid = todo.pop()
        if txid not in found:
            found.add(txid)
            todo.extend(spenders.get(txid, ()))
    return frozenset((txid, 0) for txid in found)


def _count_bounded_compositions(k, total, limit):
    """Number of ordered k-tuples in [1, limit] summing to `total` (inclusion-exclusion)."""
    if k == 0:
        return 1 if total == 0 else 0
    if total < k or total > k * limit:
        return 0
    ways = 0
    max_j = min(k, (total - k) // limit)
    for j in range(max_j + 1):
        term = math.comb(k, j) * math.comb(total - 1 - j * limit, k - 1)
        ways += term if (j % 2 == 0) else -term
    return ways


def _cum_first_part(k, total, limit, low, v):
    """Sum of _count_bounded_compositions(k - 1, total - x, limit) for x in [low, v]."""
    a, b = total - v, total - low
    km1 = k - 1
    ways = 0
    for j in range(km1 + 1):
        hi_n = b - j * limit
        if hi_n < km1:
            break
        lo_n = a - 1 - j * limit
        diff = math.comb(hi_n, km1) - (math.comb(lo_n, km1) if lo_n >= km1 else 0)
        term = math.comb(km1, j) * diff
        ways += term if (j % 2 == 0) else -term
    return ways


def sample_bounded_composition(k, total, limit, rng):
    """Sample uniformly over all ordered k-tuples in [1, limit] summing to `total`."""
    parts = []
    remaining = total
    for r_k in range(k, 1, -1):
        low = max(1, remaining - (r_k - 1) * limit)
        high = min(limit, remaining - (r_k - 1))
        rank = rng.randrange(_count_bounded_compositions(r_k, remaining, limit))
        lo, hi = low, high
        while lo < hi:
            mid = (lo + hi) // 2
            if _cum_first_part(r_k, remaining, limit, low, mid) > rank:
                hi = mid
            else:
                lo = mid + 1
        parts.append(lo)
        remaining -= lo
    parts.append(remaining)
    assert remaining >= 1 and remaining <= limit and sum(parts) == total
    return parts


def max_safe_units(token_tier):
    """Upper quantum-unit cap for coin/quantum selection so splits retain strong entropy."""
    limit = MAX_OWN_FUSED_OUTPUTS * token_tier.max_units
    return max(token_tier.max_units, (limit * 3) // 4)


def split_token_amounts(amounts, token_tier, rng, max_outputs=MAX_OWN_FUSED_OUTPUTS, min_outputs=1):
    """Split input token amounts into (fused_outputs, unmerged_remainders), or None if infeasible."""
    check_token_tier(token_tier)
    q = token_tier.quantum
    units = sum(a // q for a in amounts)
    remainders = [a % q for a in amounts if a % q]
    n_min = max(min_outputs, -(-units // token_tier.max_units))
    n_max = min(max_outputs, MAX_OWN_FUSED_OUTPUTS, units)
    if units < 1 or n_min > n_max or len(amounts) > MAX_OWN_TOKEN_INPUTS:
        return None
    # Avoid a single fused output when >= 2 are possible, and avoid deterministic [max_units]*n_low
    # saturation when another output slot is available.
    n_low = max(n_min, min(2, n_max))
    if units == n_low * token_tier.max_units and n_low < n_max:
        n_low += 1
    n = rng.randint(n_low, n_max)
    parts = sample_bounded_composition(n, units, token_tier.max_units, rng)
    return [m * q for m in parts], remainders


def check_own_tokens(input_amounts, output_amounts, token_tier):
    """Verify a client's own token outputs preserve unmerged remainders and total quanta."""
    check_token_tier(token_tier)
    q = token_tier.quantum
    fused = [a for a in output_amounts if a >= q]
    if len(input_amounts) > MAX_OWN_TOKEN_INPUTS or len(fused) > MAX_OWN_FUSED_OUTPUTS:
        raise FusionError('Too many token components of my own.')
    if sorted(a for a in output_amounts if a < q) != sorted(a % q for a in input_amounts if a % q):
        raise FusionError('My token remainders do not match my token inputs.')
    if sum(fused) != sum(a - a % q for a in input_amounts):
        raise FusionError('My fused outputs do not total the quanta of my token inputs.')


def gen_components(num_blanks, inputs, outputs, feerate, token_tier=None):
    """Build serialized components, Pedersen commitments, and partial proofs for a token round."""
    assert num_blanks >= 0
    components = []
    token_in, token_out = [], []
    for (phash, pn), (pubkey, value, tok) in inputs:
        comp = pb.Component()
        comp.input.prev_txid = bytes.fromhex(phash)[::-1]
        comp.input.prev_index = pn
        comp.input.pubkey = pubkey
        comp.input.amount = value
        if tok:
            if token_tier is None:
                raise FusionError('Token components require a CashTokenFusion round.')
            comp.input.token.category = token_tier.category
            comp.input.token.amount = tok
            token_in.append(tok)
        components.append(comp)
    for value, addr, tok in outputs:
        comp = pb.Component()
        comp.output.scriptpubkey = addr.to_script()
        comp.output.amount = value
        if tok:
            if token_tier is None:
                raise FusionError('Token components require a CashTokenFusion round.')
            comp.output.token.category = token_tier.category
            comp.output.token.amount = tok
            token_out.append(tok)
        components.append(comp)
    if token_tier is not None:
        check_own_tokens(token_in, token_out, token_tier)
    for _ in range(num_blanks):
        components.append(pb.Component(blank={}))

    return commit_components(((comp, component_contrib(comp, feerate)) for comp in components), pb)


def validate_proof_internal(proofblob, commitment, all_components, bad_components, component_feerate, token_tier=None):
    """Validate a blame proof using packed contributions and CashTokenFusion component rules."""
    if token_tier is not None:
        check_token_tier(token_tier)
    msg = proto_strict_parse(pb.Proof(), proofblob)
    componentblob = proof_component(msg, all_components, bad_components)
    comp = strict_parse_component(componentblob)
    check_component(comp, token_tier)
    check_proof_commitment(msg, commitment, componentblob, comp, component_contrib(comp, component_feerate))
    return comp.input if comp.WhichOneof('component') == 'input' else None


class UnexpectedServerResponse(Exception):
    """Malformed Electrum response (never treated as ValidationError/blame evidence)."""


_CATEGORY_HEX = re.compile('[0-9a-fA-F]{64}')
_EVEN_HEX = re.compile('(?:[0-9a-fA-F]{2})+')
_AMOUNT_DECIMAL = re.compile('0|[1-9][0-9]{0,18}')


def read_token_data(token_data):
    """Strictly parse Electrum `token_data` -> (category_tx_bytes, amount, has_nft)."""
    if not isinstance(token_data, dict):
        raise UnexpectedServerResponse('token_data is not an object')
    if not {'category', 'amount'} <= set(token_data) <= {'category', 'amount', 'nft'}:
        raise UnexpectedServerResponse('token_data has unknown or missing fields')
    category = token_data['category']
    if not isinstance(category, str) or not _CATEGORY_HEX.fullmatch(category):
        raise UnexpectedServerResponse('token_data category cannot be read')
    amount = token_data['amount']
    if isinstance(amount, str) and _AMOUNT_DECIMAL.fullmatch(amount):
        amount = int(amount)
    elif not isinstance(amount, int) or isinstance(amount, bool):
        raise UnexpectedServerResponse('token_data amount cannot be read')
    has_nft = 'nft' in token_data
    if has_nft:
        nft = token_data['nft']
        if not isinstance(nft, dict) or set(nft) != {'capability', 'commitment'}:
            raise UnexpectedServerResponse('token_data nft cannot be read')
        cap = nft['capability']
        comm = nft['commitment']
        if (cap not in ('none', 'mutable', 'minting')
                or not isinstance(comm, str)
                or (comm and not _EVEN_HEX.fullmatch(comm))
                or len(comm) > 2 * token.MAX_CONSENSUS_COMMITMENT_LENGTH):
            raise UnexpectedServerResponse('token_data nft cannot be read')
    if not (0 if has_nft else 1) <= amount <= MAX_TOKEN_AMOUNT:
        raise UnexpectedServerResponse('token_data amount is not possible')
    return bytes.fromhex(category)[::-1], amount, has_nft


def _check_electrum_token_data(token_data, inpcomp):
    if token_data is None:
        check(not inpcomp.HasField('token'), 'utxo carries no tokens')
        return
    category, amount, has_nft = read_token_data(token_data)
    check(inpcomp.HasField('token'), 'utxo carries tokens')
    check(not has_nft, 'utxo carries an nft')
    check(category == inpcomp.token.category, 'token category mismatch')
    check(amount == inpcomp.token.amount, 'token amount mismatch')


def _validate_utxo_fields(item, require_outpoint=False):
    if not isinstance(item, dict):
        raise UnexpectedServerResponse('listunspent entry is not an object')
    if require_outpoint:
        if (not isinstance(item.get('tx_hash'), str) or not _CATEGORY_HEX.fullmatch(item['tx_hash'])
                or not isinstance(item.get('tx_pos'), int) or isinstance(item.get('tx_pos'), bool)
                or not 0 <= item['tx_pos'] <= 0xFFFFFFFF):
            raise UnexpectedServerResponse('malformed listunspent entry')
    height = item.get('height')
    if not isinstance(height, int) or isinstance(height, bool) or height < 0:
        raise UnexpectedServerResponse('bad utxo height')
    value = item.get('value')
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= MAX_MONEY:
        raise UnexpectedServerResponse('bad utxo value')
    # Validate token_data schema before raising any participant blame.
    tok = None
    if item.get('token_data') is not None:
        tok = read_token_data(item['token_data'])
    return height, value, tok


def check_utxo_item(item, inpcomp):
    """Verify one Electrum listunspent entry against `inpcomp` (including token data)."""
    height, value, _tok = _validate_utxo_fields(item, require_outpoint=False)
    check(height > 0, 'not confirmed')
    check(value == inpcomp.amount, 'amount mismatch')
    _check_electrum_token_data(item.get('token_data'), inpcomp)


def electrum_supports_tokens(features):
    """True iff an Electrum `server.features` reply explicitly advertises `cashtokens: True`."""
    return isinstance(features, dict) and features.get('cashtokens') is True


def verify_electrum_token_support(network, timeout=5):
    """Confirm that the active Electrum interface supports CashTokens `include_tokens` queries.

    Returns the verified interface object, raising UnexpectedServerResponse (never
    ValidationError) if missing, unsupported, disconnected, or switched mid-call.
    """
    interface = getattr(network, 'interface', None)
    if interface is None:
        raise UnexpectedServerResponse('no active Electrum server interface')
    supported = getattr(interface, '_cashtokens_supported', None)
    if supported is None:
        if timeout <= 0:
            raise UnexpectedServerResponse('blame lookup deadline exceeded')
        features = network.synchronous_get(('server.features', []), timeout=timeout)
        supported = electrum_supports_tokens(features)
        if getattr(network, 'interface', None) is not interface:
            raise UnexpectedServerResponse('Electrum interface changed during capability check')
        interface._cashtokens_supported = supported
    if not supported:
        raise UnexpectedServerResponse('Electrum server does not advertise CashTokens support')
    return interface


def _check_vout_against_input(tx_info, address, prevhash, prevn, inpcomp, check_context=None):
    """Validate an Electrum verbose tx dict against `inpcomp` (O(1) fallback for heavy addresses)."""
    # Validate full response schema first so malformed/incomplete replies remain indeterminate
    # (UnexpectedServerResponse) and never turn into participant ValidationError blame.
    if not isinstance(tx_info, dict):
        raise UnexpectedServerResponse('transaction.get reply is not an object')
    txid = tx_info.get('txid')
    if not isinstance(txid, str) or not _CATEGORY_HEX.fullmatch(txid) or txid.lower() != prevhash.lower():
        raise UnexpectedServerResponse('transaction.get txid mismatch')
    vouts = tx_info.get('vout')
    if not isinstance(vouts, list) or not vouts:
        raise UnexpectedServerResponse('missing vout list')
    vout = None
    seen_n = set()
    spk_hex = None
    val_sats = None
    total_vout_sats = 0
    total_vout_tok = {}
    for entry in vouts:
        if not isinstance(entry, dict):
            raise UnexpectedServerResponse('malformed vout entry')
        n = entry.get('n')
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= 0xFFFFFFFF:
            raise UnexpectedServerResponse('malformed vout index')
        if n in seen_n:
            raise UnexpectedServerResponse('duplicate vout index')
        seen_n.add(n)
        spk_obj = entry.get('scriptPubKey')
        if not isinstance(spk_obj, dict) or not isinstance(spk_obj.get('hex'), str) or not _EVEN_HEX.fullmatch(spk_obj['hex']):
            raise UnexpectedServerResponse('missing scriptPubKey hex')
        val_bch = entry.get('value')
        if not isinstance(val_bch, (int, float)) or isinstance(val_bch, bool) or not math.isfinite(val_bch):
            raise UnexpectedServerResponse('bad vout value')
        entry_sats = round(val_bch * 10**8)
        if not 0 <= entry_sats <= MAX_MONEY:
            raise UnexpectedServerResponse('bad vout value')
        total_vout_sats += entry_sats
        if total_vout_sats > MAX_MONEY:
            raise UnexpectedServerResponse('impossible aggregate vout value')
        if entry.get('tokenData') is not None:
            t_cat, t_amt, _t_nft = read_token_data(entry['tokenData'])
            if t_amt:
                t_sum = total_vout_tok.get(t_cat, 0) + t_amt
                if t_sum > MAX_TOKEN_AMOUNT:
                    raise UnexpectedServerResponse('impossible aggregate vout token amount')
                total_vout_tok[t_cat] = t_sum
        if n == prevn:
            vout = entry
            spk_hex = spk_obj['hex'].lower()
            val_sats = entry_sats
    if seen_n != set(range(len(vouts))):
        raise UnexpectedServerResponse('non-contiguous vout indices')
    if 'confirmations' in tx_info:
        confs = tx_info['confirmations']
        if not isinstance(confs, int) or isinstance(confs, bool) or confs < 0:
            raise UnexpectedServerResponse('bad confirmations field')
        if confs == 0 and 'blockhash' in tx_info:
            raise UnexpectedServerResponse('contradictory confirmations and blockhash')
    elif 'blockhash' in tx_info:
        raise UnexpectedServerResponse('missing confirmations field on block transaction')
    else:
        # Omitted confirmation metadata is indistinguishable from a truncated confirmed response;
        # raw-output mismatches are still verified below, but confirmation status is indeterminate.
        confs = None
    # Cryptographically bind verbose transaction.get fields (present or missing output) to
    # the raw transaction bytes matching prevhash so a truncated or contradictory verbose
    # response (e.g. stripped tokenData or mismatched script/value) can never falsely blame
    # an honest participant.
    raw_hex = tx_info.get('hex')
    if not isinstance(raw_hex, str) or not _EVEN_HEX.fullmatch(raw_hex):
        raise UnexpectedServerResponse('cannot verify verbose transaction without raw tx hex')
    try:
        raw_bytes = bytes.fromhex(raw_hex)
        raw_txid = sha256(sha256(raw_bytes))[::-1].hex()
        raw_tx = Transaction(raw_hex)
        raw_outs = raw_tx.outputs(tokens=True)
    except Exception:
        raise UnexpectedServerResponse('malformed raw tx hex') from None
    if raw_txid.lower() != prevhash.lower() or len(raw_outs) != len(vouts):
        raise UnexpectedServerResponse('raw tx hex does not match verbose vout list')
    if vout is not None:
        (_otype, raw_dest, raw_val), raw_td = raw_outs[prevn]
        try:
            raw_spk_hex = raw_dest.to_script().hex().lower()
        except Exception:
            raise UnexpectedServerResponse('cannot extract scriptPubKey from raw tx output') from None
        if raw_val != val_sats or raw_spk_hex != spk_hex:
            raise UnexpectedServerResponse('verbose vout contradicts raw tx output')
        v_td = vout.get('tokenData')
        if v_td is None:
            if raw_td is not None:
                raise UnexpectedServerResponse('verbose vout omits tokenData present in raw tx')
        else:
            if raw_td is None:
                raise UnexpectedServerResponse('verbose vout claims tokenData absent from raw tx')
            v_cat, v_amt, v_nft = read_token_data(v_td)
            if raw_td.id != v_cat or raw_td.amount != v_amt or raw_td.has_nft() != v_nft:
                raise UnexpectedServerResponse('verbose tokenData contradicts raw tx output')
            if v_nft:
                raw_cap = ('minting' if raw_td.is_minting_nft()
                           else ('mutable' if raw_td.is_mutable_nft() else 'none'))
                if v_td['nft']['capability'] != raw_cap or v_td['nft']['commitment'].lower() != raw_td.commitment.hex():
                    raise UnexpectedServerResponse('verbose nft tokenData contradicts raw tx output')

    if check_context is not None:
        check_context()
    # Independently established raw-output mismatches are always cryptographically sound evidence.
    check(vout is not None, 'missing or spent or scriptpubkey mismatch')
    check(spk_hex == address.to_script().hex(), 'missing or spent or scriptpubkey mismatch')
    check(val_sats == inpcomp.amount, 'amount mismatch')
    _check_electrum_token_data(vout.get('tokenData'), inpcomp)
    if confs is None:
        raise UnexpectedServerResponse('missing confirmations field in transaction.get response')
    check(confs > 0, 'not confirmed')


def _rpc_error_info(exc):
    codes = set()
    primary_msgs = []
    data_msgs = []
    ambiguous = False

    def record_code(val):
        nonlocal ambiguous
        if isinstance(val, int) and not isinstance(val, bool):
            codes.add(val)
        else:
            ambiguous = True

    def record_msg(val, in_data):
        (data_msgs if in_data else primary_msgs).append(val)

    if hasattr(exc, 'code'):
        record_code(getattr(exc, 'code'))

    roots = []
    if isinstance(exc, (str, dict, list, tuple)):
        roots.append(exc)
    elif exc is not None:
        s_msg = getattr(exc, 'server_msg', None)
        if s_msg is not None:
            roots.append(s_msg)
        args = getattr(exc, 'args', None)
        if isinstance(args, (list, tuple)):
            roots.extend(args)
        elif args is not None:
            roots.append(args)
        if isinstance(exc, BaseException) and not args:
            fallback = str(exc)
            if fallback.strip():
                roots.append(fallback)
        elif s_msg is None and args is None and not isinstance(exc, BaseException):
            ambiguous = True

    active = set()
    done = set()
    steps = 0

    def visit(obj, in_data=False):
        nonlocal ambiguous, steps
        if ambiguous or obj is None:
            return
        steps += 1
        if steps > 64:
            ambiguous = True
            return
        if isinstance(obj, str):
            if obj.strip():
                record_msg(obj, in_data)
            return
        if not isinstance(obj, (dict, list, tuple)):
            ambiguous = True
            return
        oid = id(obj)
        ckey = (oid, in_data)
        if oid in active:
            ambiguous = True
            return
        if ckey in done:
            return
        active.add(oid)
        if isinstance(obj, dict):
            allowed = {'code', 'message', 'error', 'data'} | ({'jsonrpc', 'id'} if 'error' in obj else set())
            for k, val in obj.items():
                if k not in allowed:
                    if val not in (None, '', [], {}):
                        ambiguous = True
                elif k in ('jsonrpc', 'id'):
                    continue
                elif k == 'code':
                    record_code(val)
                elif k == 'message':
                    if isinstance(val, str) and val.strip():
                        record_msg(val, in_data)
                    else:
                        ambiguous = True
                elif k == 'error':
                    if isinstance(val, str) and val.strip():
                        record_msg(val, in_data)
                    elif isinstance(val, dict) and val:
                        visit(val, in_data=in_data)
                    else:
                        ambiguous = True
                elif k == 'data' and val is not None:
                    if isinstance(val, str):
                        if val.strip():
                            data_msgs.append(val)
                    elif isinstance(val, (dict, list, tuple)):
                        if val:
                            visit(val, in_data=True)
                    else:
                        ambiguous = True
        else:
            for item in obj:
                if item is not None:
                    visit(item, in_data=in_data)
        active.discard(oid)
        done.add(ckey)

    for root in roots:
        visit(root, in_data=False)
    if not roots and not primary_msgs and not data_msgs and isinstance(exc, BaseException):
        fallback = str(exc)
        if fallback.strip():
            primary_msgs.append(fallback)
    return codes, primary_msgs, data_msgs, ambiguous


_CANONICAL_MISSING_TX_EXACT = frozenset((
    'no such mempool or blockchain transaction',
    'no such mempool or blockchain transaction. use gettransaction for wallet transactions',
    'no such blockchain transaction',
    'transaction not found',
    'tx not found',
))


def _normalize_rpc_msg(text):
    # Normalize case, whitespace, and trailing punctuation; reject extra qualifiers.
    return ' '.join(text.strip().rstrip('.').lower().split())


def _is_missing_tx_error(exc):
    """True only when an Electrum server unambiguously reports that a txid does not exist."""
    codes, primary_msgs, data_msgs, ambiguous = _rpc_error_info(exc)
    if ambiguous:
        return False
    if any(c != -5 for c in codes):
        return False
    if not primary_msgs:
        return False
    return all(_normalize_rpc_msg(raw) in _CANONICAL_MISSING_TX_EXACT for raw in primary_msgs + data_msgs)


def check_input_electrumx(network, inpcomp, timeout=5):
    """Verify an InputComponent against ElectrumX using `include_tokens`."""
    if timeout <= 0:
        raise UnexpectedServerResponse('blame lookup deadline exceeded')
    deadline = time.monotonic() + timeout

    def remaining():
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise UnexpectedServerResponse('blame lookup deadline exceeded')
        return min(5.0, rem)

    interface = verify_electrum_token_support(network, timeout=remaining())

    def ensure_valid_context():
        if getattr(network, 'interface', None) is not interface:
            raise UnexpectedServerResponse('Electrum interface changed during verification')
        if deadline - time.monotonic() <= 0:
            raise UnexpectedServerResponse('blame lookup deadline exceeded')

    address = Address.from_pubkey(inpcomp.pubkey)
    prevhash = inpcomp.prev_txid[::-1].hex()
    prevn = inpcomp.prev_index
    sh = address.to_scripthash_hex()
    rem_for_list = remaining()
    # Reserve part of the existing deadline so a full listunspent timeout still leaves
    # budget for the O(1) transaction.get fallback without extending the blame deadline.
    list_timeout = rem_for_list * 0.65 if rem_for_list > 0.2 else rem_for_list
    try:
        u = network.synchronous_get(('blockchain.scripthash.listunspent', [sh, LISTUNSPENT_TOKEN_FILTER]),
                                    timeout=list_timeout)
    except Exception as exc:
        if isinstance(exc, UnexpectedServerResponse):
            raise
        ensure_valid_context()
        # Heavy/dust-spammed addresses can cause listunspent timeouts or oversize errors;
        # fall back to an O(1) transaction lookup to still catch invalid/fake/mismatched inputs.
        try:
            tx_info = network.synchronous_get(('blockchain.transaction.get', [prevhash, True]),
                                              timeout=remaining())
        except Exception as tx_exc:
            if isinstance(tx_exc, UnexpectedServerResponse):
                raise
            ensure_valid_context()
            if _is_missing_tx_error(tx_exc):
                raise ValidationError('missing or spent or scriptpubkey mismatch') from None
            raise exc
        ensure_valid_context()
        _check_vout_against_input(tx_info, address, prevhash, prevn, inpcomp, check_context=ensure_valid_context)
        # tx output matched, but we could not prove unspent status because listunspent failed
        raise exc
    ensure_valid_context()
    if not isinstance(u, list):
        raise UnexpectedServerResponse('listunspent reply is not a list')
    matched = None
    seen_ops = set()
    seen_tx_heights = {}
    seen_tx_bch = {}
    seen_tx_tok = {}
    total_reply_bch = 0
    total_reply_tok = {}
    for item in u:
        height, value, tok = _validate_utxo_fields(item, require_outpoint=True)
        tx_hash = item['tx_hash'].lower()
        prev_height = seen_tx_heights.get(tx_hash)
        if prev_height is None:
            seen_tx_heights[tx_hash] = height
        elif prev_height != height:
            raise UnexpectedServerResponse('contradictory tx heights in listunspent')
        op_key = (tx_hash, item['tx_pos'])
        if op_key in seen_ops:
            raise UnexpectedServerResponse('duplicate outpoint in listunspent')
        seen_ops.add(op_key)
        tx_bch = seen_tx_bch.get(tx_hash, 0) + value
        if tx_bch > MAX_MONEY:
            raise UnexpectedServerResponse('impossible aggregate tx value in listunspent')
        seen_tx_bch[tx_hash] = tx_bch
        total_reply_bch += value
        if total_reply_bch > MAX_MONEY:
            raise UnexpectedServerResponse('impossible aggregate BCH value in listunspent')
        if tok is not None:
            t_cat, t_amt, _t_nft = tok
            if t_amt:
                t_key = (tx_hash, t_cat)
                tx_tok = seen_tx_tok.get(t_key, 0) + t_amt
                if tx_tok > MAX_TOKEN_AMOUNT:
                    raise UnexpectedServerResponse('impossible aggregate token amount in listunspent')
                seen_tx_tok[t_key] = tx_tok
                cat_tok = total_reply_tok.get(t_cat, 0) + t_amt
                if cat_tok > MAX_TOKEN_AMOUNT:
                    raise UnexpectedServerResponse('impossible aggregate category token amount in listunspent')
                total_reply_tok[t_cat] = cat_tok
        if matched is None and prevhash == tx_hash and prevn == item['tx_pos']:
            matched = item
    ensure_valid_context()
    if matched is None:
        raise ValidationError('missing or spent or scriptpubkey mismatch')
    check_utxo_item(matched, inpcomp)
