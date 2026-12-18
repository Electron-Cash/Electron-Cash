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
"""CashTokenFusion server endpoint (protocol `alpha13-token1`)."""

from collections import namedtuple
from math import ceil
from weakref import WeakSet

from . import fusion_token_pb2 as token_pb
from . import server
from . import token_protocol as tt
from .server import Params
from .util import FusionError, component_fee
from .validation import ValidationError, check_playercommit, validate_blame

TokenTierPool = namedtuple('TokenTierPool', 'tier category quantum')

# Coarse BCH tier ladder for CashTokenFusion pools (8 tiers vs alpha13's 72 E12 tiers):
# concentrates token liquidity ~9x while staying within the scaled fee-fuzz privacy band.
TOKEN_BCH_TIERS = (10_000, 33_000, 100_000, 330_000, 1_000_000, 3_300_000, 10_000_000, 33_000_000)


def _min_feasible_players(tier):
    """Absolute minimum live players that can mathematically meet `tier`'s token floors."""
    max_outputs = min(tt.MAX_OWN_FUSED_OUTPUTS, tt.max_safe_units(tier),
                      tt.MAX_OWN_TOKEN_INPUTS * (tt.MAX_TOKEN_AMOUNT // tier.quantum))
    return max(ceil(tier.min_token_inputs / tt.MAX_OWN_TOKEN_INPUTS),
               ceil(tier.min_fused_outputs / max_outputs))


def _pool_threshold(tier):
    """Smallest pool that could meet the floors. Check actual counts again in the round."""
    required = _min_feasible_players(tier)
    if required > Params.max_clients:
        raise ValueError(f'CashTokenFusion floors require at least {required} players, maximum is {Params.max_clients}')
    return max(Params.min_clients, required)


def min_excess_fee():
    """Minimum per-player excess fee allowing for the 9-byte quantum OP_RETURN push."""
    overhead = Params.overhead + 1 + tt.QUANTUM_PUSH_LEN
    overhead_fee = component_fee(overhead, Params.component_feerate)
    return max(Params.min_excess_fee, (overhead_fee + Params.min_safe_clients - 1) // Params.min_safe_clients)


class TokenClientThread(server.ClientThread):
    wire = token_pb


class TokenCovertServer(server.CovertServer):
    max_connections = 1000  # 25 players * (23 slots + 6 spares) = 725 + margin
    max_total_connections = 4000  # shared process-wide cap across concurrent covert servers
    _shared_clients = WeakSet()
    max_connections_per_ip = 64  # prevents single-IP covert-slot saturation while tolerating shared Tor exits
    max_pings = 20

    def __init__(self, bindhost, token_tier, port=0, upnp=None, ssl_context=None):
        super().__init__(bindhost, port=port, upnp=upnp, ssl_context=ssl_context)
        self.token_tier = token_tier

    def check_component(self, msg, round_pubkey, feerate):
        return tt.check_covert_component(msg, round_pubkey, feerate, self.token_tier)

    def new_client_job(self, client):
        tt.limit_covert_frames(client.connection)
        super().new_client_job(client)


class TokenFusionController(server.FusionController):
    max_rounds = 6
    max_false_blames = 3

    def __init__(self, network, tier, clients, bindhost, token_tier=None, upnp=None, announcehost=None,
                 ssl_context=None):
        super().__init__(network, tier, clients, bindhost, upnp=upnp, announcehost=announcehost,
                         ssl_context=ssl_context)
        self.token_tier = token_tier
        self.min_excess_fee = min_excess_fee()

    def new_covert_server(self):
        return TokenCovertServer(self.bindhost, self.token_tier, upnp=self.upnp, ssl_context=self.ssl_context)

    def fusion_begin(self, covert_domain, covert_port, begin_time):
        covert_ssl = self.ssl_context is not None
        begin = token_pb.FusionBegin(tier=self.tier, covert_domain=covert_domain, covert_port=covert_port,
                                     covert_ssl=covert_ssl, server_time=begin_time, token_tier=self.token_tier)
        return begin, tt.calc_initial_hash(tt.VERSION, self.tier, covert_domain, covert_port, covert_ssl, begin_time,
                                           self.token_tier)

    def check_playercommit(self, msg):
        return check_playercommit(msg, self.min_excess_fee, Params.max_excess_fee, Params.num_components)

    def check_client_count(self):
        super().check_client_count()
        if self.token_tier is not None:
            live = tuple(c for c in self.clients if not c.dead)
            if len(live) < _min_feasible_players(self.token_tier):
                self._check_stopped()
                self.abandon('too few remaining live players for token floors')

    def find_duplicate_outpoints(self, all_components):
        return tt.find_duplicate_input_outpoints(all_components)

    def duplicate_outpoint_counts(self, all_components):
        return tt.duplicate_input_outpoint_counts(all_components)

    def check_component_list(self, all_components, skip_signatures):
        self._blame_input_floor_ambiguous = False
        if len(all_components) > len(self.clients) * Params.num_components:
            self.abandon('more components than the players could have signed')
        summary = None
        if self.token_tier is not None or not skip_signatures:
            summary = tt.summarize_components(all_components, self.token_tier)
        if self.token_tier is not None:
            if skip_signatures:
                # Honest CashTokenFusion clients must refuse to reveal MyProofsList when fewer
                # than MIN_BLAME_FOREIGN_PLAYERS foreign component sets or foreign inputs exist.
                # Neutrally abandon before requesting proofs when even a 1-input client cannot pass,
                # and mark the ambiguous multi-input range so legal proof refusals are never struck.
                if (len(all_components) < (tt.MIN_BLAME_FOREIGN_PLAYERS + 1) * Params.num_components
                        or summary.inputs < tt.MIN_BLAME_FOREIGN_PLAYERS + 1):
                    self.abandon('too few covert components to enter blame safely')
                self._blame_input_floor_ambiguous = (
                    summary.inputs < tt.MIN_BLAME_FOREIGN_PLAYERS + Params.num_components
                )
                return
            if summary.token_in > tt.MAX_TOKEN_AMOUNT:
                self.abandon('token total exceeds maximum token supply')
            if not tt.round_floor_ok(summary, self.token_tier, num_players=len(self.clients)):
                self.abandon('too few token components in this round')
        if not skip_signatures:
            if summary.bch_in > tt.MAX_MONEY or summary.bch_out > tt.MAX_MONEY:
                self.abandon('BCH total exceeds maximum money supply')
            if tt.estimated_fusion_tx_size(all_components, self.token_tier) > tt.MAX_STANDARD_TX_SIZE:
                self.abandon('transaction exceeds standard size limit')

    def tx_from_components(self, all_components, session_hash):
        return tt.tx_from_components(all_components, session_hash, self.token_tier)

    def tx_sighash(self, tx, i):
        return tt.tx_sighash(tx, i, self.token_tier)

    def tx_sighash_type(self):
        return tt.sighash_type(self.token_tier)

    def validate_blame(self, blame, encproof, src_commit_blob, dest_commit_blob, all_components, bad_components):
        return validate_blame(blame, encproof, src_commit_blob, dest_commit_blob, all_components, bad_components,
                              Params.component_feerate, validate_proof=self.validate_proof)

    def validate_proof(self, proofblob, commitment, all_components, bad_components, component_feerate):
        return tt.validate_proof_internal(proofblob, commitment, all_components, bad_components, component_feerate,
                                          self.token_tier)

    def check_input(self, inpcomp, timeout=5):
        tt.check_input_electrumx(self.network, inpcomp, timeout=timeout)


class TokenFusionServer(server.FusionServer):
    protocol_version = tt.VERSION
    max_connections = 500
    max_connections_per_ip = 6
    joinpools_timeout = 20
    max_wait_time = 3600            # 60 min max waiting tenure per connection
    waiting_pool_tag_max = 16       # max queued+pooled clients per tag on one pool
    max_dynamic_categories = 64     # active arbitrary categories permitted via wildcard tiers
    max_dynamic_categories_per_ip = 2  # per-canonical-IP cap on active wildcard categories

    def __init__(self, config, network, bindhost, port, token_tiers, upnp=None, announcehost=None,
                 donation_address=None, tiers=None, ssl_context=None, exempt_testnet=True):
        by_key, wildcard_tiers = tt.validate_token_tiers(token_tiers, err_cls=ValueError)
        thresholds = {key: _pool_threshold(tier) for key, tier in by_key.items()}
        self._wildcard_thresholds = {q: _pool_threshold(tier) for q, tier in wildcard_tiers.items()}
        bch_tiers = TOKEN_BCH_TIERS if tiers is None else tuple(tiers)
        if not bch_tiers or any(not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= (1 << 64) - 1
                                for t in bch_tiers):
            raise ValueError('CashTokenFusion BCH tiers must be uint64 positive integers')
        if len(set(bch_tiers)) != len(bch_tiers):
            raise ValueError('CashTokenFusion BCH tiers must be unique')
        if len(bch_tiers) > tt.MAX_SERVER_BCH_TIERS:
            raise ValueError('too many CashTokenFusion BCH tiers')
        tt.verify_electrum_token_support(network)
        super().__init__(config, network, bindhost, port, upnp=upnp, announcehost=announcehost,
                         donation_address=donation_address, ssl_context=ssl_context,
                         exempt_testnet=exempt_testnet)
        self.clientclass = TokenClientThread
        self.token_tiers = by_key
        self._explicit_categories = frozenset(cat for cat, _q in by_key)
        self.wildcard_tiers = wildcard_tiers
        self.bch_tiers = bch_tiers
        tag_max = self.waiting_pool_tag_max
        self.waiting_pools = {t: server.WaitingPool(Params.min_clients, tag_max) for t in bch_tiers}
        for (category, quantum), threshold in thresholds.items():
            for tier in bch_tiers:
                self.waiting_pools[TokenTierPool(tier, category, quantum)] = server.WaitingPool(threshold, tag_max)
        self._static_pool_keys = frozenset(self.waiting_pools)
        self._dynamic_keys = set()

    def max_clients_for(self, key):
        if isinstance(key, TokenTierPool):
            return min(Params.max_clients, tt.MAX_TOKEN_AMOUNT // key.quantum)
        return super().max_clients_for(key)

    def _prune_dynamic_pools(self):
        if not getattr(self, '_dynamic_keys', None):
            return
        with self.lock:
            stale = []
            for key in list(self._dynamic_keys):
                pool = self.waiting_pools.get(key)
                if pool is None or (not pool.pool and not pool.queue):
                    stale.append(key)
            for key in stale:
                self._dynamic_keys.discard(key)
                self.waiting_pools.pop(key, None)

    def on_pools_updated(self):
        self._prune_dynamic_pools()

    def reset_timer(self):
        self._prune_dynamic_pools()
        super().reset_timer()

    def ip_max_simul_fuse(self, msg):
        # Match client limit=1 on CashTokenFusion pools so one IP cannot hold 3/8 seats
        # to trigger zero-strike floor aborts or dominate a token round's anonymity set.
        return 1 if msg.HasField('token_tier_category') else Params.ip_max_simul_fuse

    def server_hello(self, donation_address):
        announced = list(self.token_tiers.values()) + list(self.wildcard_tiers.values())
        return token_pb.ServerHello(num_components=Params.num_components,
                                    component_feerate=Params.component_feerate,
                                    min_excess_fee=min_excess_fee(),
                                    max_excess_fee=Params.max_excess_fee,
                                    tiers=self.bch_tiers,
                                    donation_address=donation_address,
                                    token_tiers=announced)

    def pools_for(self, client, msg):
        tiers = set(msg.tiers)
        if not tiers.issubset(self.bch_tiers):
            raise ValidationError('Invalid tier selected')
        if not msg.HasField('token_tier_category'):
            if msg.token_tier_quanta:
                raise ValidationError('CashTokenFusion quanta without a category')
            return {key: self.waiting_pools[key] for key in tiers}
        cat = msg.token_tier_category
        if len(cat) != 32 or tt.is_wildcard_category(cat):
            raise ValidationError('Invalid CashTokenFusion category')
        quanta = set(msg.token_tier_quanta)
        if not quanta:
            raise ValidationError('No CashTokenFusion quanta')
        if len(quanta) > tt.MAX_SELECTED_QUANTA:
            raise ValidationError('Too many CashTokenFusion quanta selected')
        if cat in self._explicit_categories or not self.wildcard_tiers:
            if not all((cat, quantum) in self.token_tiers for quantum in quanta):
                raise ValidationError('Invalid CashTokenFusion quantum selected')
            return {TokenTierPool(tier, cat, quantum): self.waiting_pools[TokenTierPool(tier, cat, quantum)]
                    for tier in tiers for quantum in quanta}
        if not all(quantum in self.wildcard_tiers for quantum in quanta):
            raise ValidationError('Invalid CashTokenFusion quantum selected')
        too_many = None
        pools = {}
        def client_ip_key(c):
            k = getattr(c, '_ip_key', None)
            if k is None:
                raw_ip = getattr(c, '_peer_ip', None) or getattr(c, 'ip', None)
                if raw_ip:
                    try:
                        k = server.address_key(raw_ip)
                    except ValueError:
                        k = raw_ip
            return k

        def client_is_exempt(c):
            if not self.exempt_loopback_connections:
                return False
            cached = getattr(c, '_ip_exempt', None)
            if cached is not None:
                return cached
            raw_ip = getattr(c, '_peer_ip', None) or getattr(c, 'ip', None)
            if not raw_ip:
                return False
            try:
                return server.is_loopback_ip(raw_ip)
            except ValueError:
                return False

        ip_key = None if client_is_exempt(client) else client_ip_key(client)
        with self.lock:
            self._prune_dynamic_pools()
            active_dyn = {k.category for k in self._dynamic_keys}
            if cat not in active_dyn and len(active_dyn) >= self.max_dynamic_categories:
                too_many = 'Too many active CashTokenFusion categories'
            elif ip_key is not None and self.max_dynamic_categories_per_ip is not None:
                ip_cats = {k.category for k in self._dynamic_keys
                           if (p := self.waiting_pools.get(k)) is not None
                           and (any(client_ip_key(c) == ip_key for c in p.pool)
                                or any(client_ip_key(c) == ip_key for c in p.queue))}
                if cat not in ip_cats and len(ip_cats) >= self.max_dynamic_categories_per_ip:
                    too_many = 'Too many active CashTokenFusion categories for your address'
            if too_many is None:
                tag_max = self.waiting_pool_tag_max
                for tier in tiers:
                    for quantum in quanta:
                        key = TokenTierPool(tier, cat, quantum)
                        pool = self.waiting_pools.get(key)
                        if pool is None:
                            pool = server.WaitingPool(self._wildcard_thresholds[quantum], tag_max)
                            self.waiting_pools[key] = pool
                            self._dynamic_keys.add(key)
                        pools[key] = pool
        if too_many is not None:
            raise ValidationError(too_many)
        return pools

    def status_update(self, statuses):
        update = token_pb.TierStatusUpdate()
        for key, status in statuses.items():
            if isinstance(key, TokenTierPool):
                ts = update.token_tier_statuses.add(tier=key.tier, quantum=key.quantum,
                                                    players=status.players, min_players=status.min_players)
                if status.HasField('max_players'):
                    ts.max_players = status.max_players
                if status.HasField('time_remaining'):
                    ts.time_remaining = status.time_remaining
            else:
                update.statuses[key].ParseFromString(status.SerializeToString())
        return update

    def new_fusion(self, key, clients):
        if isinstance(key, TokenTierPool):
            tier = key.tier
            token_tier = self.token_tiers.get((key.category, key.quantum))
            if token_tier is None:
                token_tier = tt.materialize_token_tier(self.wildcard_tiers[key.quantum], key.category)
        else:
            tier, token_tier = key, None
        return TokenFusionController(self.network, tier, clients, self.bindhost, token_tier=token_tier, upnp=self.upnp,
                                     announcehost=self.announcehost, ssl_context=self.ssl_context)
