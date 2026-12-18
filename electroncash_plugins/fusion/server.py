#!/usr/bin/env python3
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
A basic server implementation for CashFusion. Does not natively offer SSL
support, however a server admin may run an SSL server proxy such as nginx for
that purpose.
"""

import secrets
import sys
import threading
import time
import traceback
import weakref
from collections import defaultdict
from weakref import WeakSet

import electroncash.schnorr as schnorr
from electroncash.address import Address
from electroncash import networks
from electroncash.util import PrintError, ServerError, TimeoutException
from . import fusion_pb2 as pb
from . import compatibility
from .comms import (send_pb, recv_pb, ClientHandlerThread, GenericServer,
                    address_key, is_loopback_ip, get_current_genesis_hash)
from .protocol import Protocol
from .token_protocol import limit_covert_frames
from .util import (FusionError, sha256, calc_initial_hash, calc_round_hash, gen_keypair, tx_from_components,
                   rand_position)
from .validation import (check_playercommit, check_covert_component, validate_blame, ValidationError,
                         check_input_electrumx)

# Resistor "E series" values -- round numbers that are almost geometrically uniform
E6  = [1.0, 1.5, 2.2, 3.3, 4.7, 6.8]
E12 = [1.0, 1.2, 1.5, 1.8, 2.2, 2.7, 3.3, 3.9, 4.7, 5.6, 6.8, 8.2]
E24 = [1.0, 1.1, 1.2, 1.3, 1.5, 1.6, 1.8, 2.0, 2.2, 2.4, 2.7, 3.0, 3.3, 3.6, 3.9, 4.3, 4.7, 5.1, 5.6, 6.2, 6.8, 7.5, 8.2, 9.1]

# TODO - make these configurable
class Params:
    num_components = 23
    component_feerate = 1000 # sats/kB
    max_excess_fee = 300000 # sats
    tiers = [round(b*s) for b in [10000, 100000, 1000000, 10000000, 100000000, 1000000000] for s in E12]

    # How many clients do we want before starting a fusion?
    min_clients = 8
    # If all clients submitted largest possible component (uncompressed p2pkh input), how many could we take until the result would exceed 100 kB standard tx size limitation?
    max_clients = (100000 - 12) // (num_components * 173)

    # Every round, clients leave ... How many clients do we need as an absolute minimum (for privacy)?
    min_safe_clients = 6

    # Choose the minimum excess fee based on dividing the overhead amongst players, in the smallest fusion
    # (these overhead numbers assume op_return script size of 1 + 5 (lokad) + 33 (session hash) )
    if min_safe_clients * num_components >= 2 * 0xfc:
        # the smallest fusion could require 3-byte varint for both inputs and outputs lists
        overhead = 62
    elif min_safe_clients * num_components >= 0xfc:
        # the smallest fusion could require 3-byte varint for either inputs or outputs lists
        overhead = 60
    else:
        # the smallest fusion will use 1-byte varint for both inputs and outputs lists
        overhead = 58
    min_excess_fee = (overhead + min_safe_clients - 1) // min_safe_clients

    # How many clients can share same tag on a given tier (if more try to join, reject)
    max_tier_client_tags = 100

    # For a given IP, how many players can they represent in the same fuse?
    ip_max_simul_fuse = 3

    # Guaranteed time to launch a fusion if the pool has stayed at or above min_clients for this long.
    start_time_max = 1200
    # Inter-fusion delay -- after starting any fusion, wait this long before starting the next one (unless hit max time or pool is full).
    start_time_spacing = 120
    # But don't start a fusion if it has only been above min_clients for a short time (unless pool is full).
    start_time_min = 400

    # whether to print a lot of logs
    noisy = False

    # Reject covert frames exceeding 403 bytes on header arrival (token_protocol.limit_covert_frames).
    limit_covert_frames = False


# How long covert connections are allowed to stay open without activity.
# note this needs to consider the maximum interval between messages:
# - how long from first connection to last possible Tor component submission?
# - how long from one round's component submission to the next round's component submission?
COVERT_CLIENT_TIMEOUT = 40

# used for non-cryptographic purposes
import random
rng = random.Random()
rng.seed(secrets.token_bytes(32))

def clientjob_send(client, msg, timeout = Protocol.STANDARD_TIMEOUT):
    client.send(msg, timeout=timeout)
def clientjob_goodbye(client, text):
    # a gentler goodbye than killing
    if text is not None:
        client.send_error(text)
    raise client.Disconnect

class ClientThread(ClientHandlerThread):
    """Basic thread per connected client."""
    wire = pb

    def recv(self, *expected_msg_names, timeout=Protocol.STANDARD_TIMEOUT):
        submsg, mtype = recv_pb(self.connection, self.wire.ClientMessage, *expected_msg_names, timeout=timeout)
        return submsg

    def send(self, submsg, timeout=Protocol.STANDARD_TIMEOUT):
        wrapper = self.wire.ServerMessage
        if submsg.DESCRIPTOR not in wrapper._messagedescriptor_names:
            wrapper = pb.ServerMessage
        send_pb(self.connection, wrapper, submsg, timeout=timeout)

    def send_error(self, msg):
        self.send(self.wire.Error(message=msg), timeout=Protocol.STANDARD_TIMEOUT)

    def error(self, msg):
        self.send_error(msg)
        raise FusionError(f'Rejected client: {msg}')

class ClientTag(bytes):
    """ enhanced bytes object to represent a pool tag """
    __slots__ = ()
    def __new__(cls, ipstr, tagbytes, maxsimul):
        ipb = ipstr.encode()
        b = bytes([maxsimul, len(ipb)]) + ipb + tagbytes
        return super().__new__(cls, b)
    @property
    def maxsimul(self):
        return self[0]
class TagStatus:
    __slots__ = ('pool', 'all_')
    def __init__(self):
        self.pool = 0
        self.all_ = 0

class WaitingPool:
    """ a waiting pool for a specific tier """
    def __init__(self, fill_threshold, tag_max):
        self.pool = set() # clients who will be put into fusion round if started at this tier
        self.queue = list() # clients who are waiting due to tags being full
        self.tags = defaultdict(TagStatus) # how are the various tags
        self.fill_threshold = fill_threshold # minimum number of pool clients to trigger setting fill_time
        self.fill_time = None # when did pool exceed fill_threshold
        self.tag_max = tag_max # how many clients can share same tag (in pool and queue)
    def check_add(self, client):
        for t in client.tags:
            ts = self.tags.get(t)
            if ts is not None and ts.all_ >= self.tag_max:
                return "too many clients with same tag"
    def _add_pool(self, client):
        self.pool.add(client)
        for t in client.tags:
            ts = self.tags[t]
            ts.pool += 1
        if len(self.pool) == self.fill_threshold:
            self.fill_time = time.monotonic()
    def add(self, client):
        can_pool = True
        for t in client.tags:
            ts = self.tags[t]
            ts.all_ += 1
            if ts.pool >= t.maxsimul:
                can_pool = False
        if can_pool:
            self._add_pool(client)
        else:
            self.queue.append(client)
        return can_pool
    def remove(self, client):
        # make sure to call try_move_from_queue() after calling this
        try:
            self.pool.remove(client)
        except KeyError:
            in_pool = False
            try:
                self.queue.remove(client)
            except ValueError:
                return False
        else:
            in_pool = True
            if len(self.pool) < self.fill_threshold:
                self.fill_time = None

        for t in client.tags:
            ts = self.tags[t]
            ts.all_ -= 1
            if in_pool:
                ts.pool -= 1
            if ts.all_ == 0: # cleanup for no-longer-used tags
                del self.tags[t]
        return True
    def try_move_from_queue(self, max_pool=None):
        # attempt to move clients from queue into pool without exceeding pool capacity
        limit = Params.max_clients if max_pool is None else max_pool
        moved = []
        for client in self.queue:
            if len(self.pool) >= limit:
                break
            for t in client.tags:
                ts = self.tags[t]
                if ts.pool >= t.maxsimul:
                    break
            else:
                self._add_pool(client)
                moved.append(client)
        for client in moved:
            self.queue.remove(client)

class FusionServer(GenericServer):
    """Server for clients waiting to start a fusion. New clients get a
    ClientThread made for them, and they are put into the waiting pools.
    Once a Fusion thread is started, the ClientThreads are passed over to
    a FusionController to run the rounds."""

    # Protocol version required in ClientHello (overridden by subclasses such as TokenFusionServer).
    protocol_version = Protocol.VERSION
    joinpools_timeout = 120
    max_wait_time = None  # optional max seconds a client may wait in waiting_pools (None = unlimited, alpha13 default)

    def __init__(self, config, network, bindhost, port, upnp = None, announcehost = None, donation_address = None,
                 ssl_context = None, exempt_testnet = True):
        assert network
        assert isinstance(donation_address, (Address, type(None)))
        compatibility.check()
        super().__init__(bindhost, port, ClientThread, upnp = upnp, ssl_context = ssl_context)
        self.config = config
        self.network = network
        self.is_testnet = networks.net.TESTNET
        self.exempt_testnet = bool(exempt_testnet)
        self.announcehost = announcehost
        self.donation_address = donation_address
        self.waiting_pools = {t: WaitingPool(Params.min_clients, Params.max_tier_client_tags) for t in Params.tiers}
        self._active_controllers = WeakSet()
        self._covert_servers = WeakSet()
        self._surviving_handlers = set()
        self.t_last_fuse = time.monotonic() # when the last fuse happened; as a placeholder, set this to startup time.
        self.reset_timer()

    def _retain_live_handlers(self, handlers):
        """Track handler threads that outlive their covert/controller teardown until they terminate."""
        with self.lock:
            self._surviving_handlers = {
                h for h in self._surviving_handlers if getattr(h, 'is_alive', lambda: False)()
            }
            for h in handlers:
                if getattr(h, 'is_alive', lambda: False)():
                    self._surviving_handlers.add(h)

    def _on_stopping_locked(self):
        for ctl in list(getattr(self, '_active_controllers', ())):
            try:
                ctl.mark_stopping()
            except Exception:
                pass

    def stop(self, reason = None):
        super().stop(reason = reason)
        with self.lock:
            controllers = list(getattr(self, '_active_controllers', ()))
            coverts = list(getattr(self, '_covert_servers', ()))
            surviving = [h for h in getattr(self, '_surviving_handlers', ())
                         if getattr(h, 'is_alive', lambda: False)()]
            if hasattr(self, '_surviving_handlers'):
                self._surviving_handlers = set(surviving)
        for ctl in controllers:
            try:
                ctl.stop(reason or 'server stopped')
            except Exception:
                pass
        for cov in coverts:
            try:
                cov.stop(reason or 'server stopped')
            except Exception:
                pass
        for h in surviving:
            kill_fn = getattr(h, 'kill', None)
            if callable(kill_fn):
                try:
                    kill_fn(reason = reason or 'server stopped', immediate = True)
                except TypeError:
                    try:
                        kill_fn(reason = reason or 'server stopped')
                    except Exception:
                        pass
                except Exception:
                    pass

    def run(self):
        try:
            super().run()
        finally:
            with self.lock:
                controllers = list(getattr(self, '_active_controllers', ()))
                self.waiting_pools.clear() # gc clean
            for ctl in controllers:
                try:
                    ctl.stop('server stopped')
                except Exception:
                    pass

    def reset_timer(self, ):
        """ Scan pools for the favoured fuse:
        - Out of the pool(s) with the most number of players,
        - Choose the pool with the earliest fill time;
        - If no pools are filled then there is no favoured fuse.
        (since fill time is a float, this will almost always be unique)
        """
        with self.lock:
            time_best = None
            tier_best = None
            size_best = 0
            for t, pool in self.waiting_pools.items():
                ft = pool.fill_time
                if ft is None:
                    continue
                size = len(pool.pool)
                if size >= size_best:
                    if time_best is None or ft < time_best or size > size_best:
                        time_best = ft
                        tier_best = t
                        size_best = size
            if time_best is None:
                self.tier_best_starttime = None
            else:
                self.tier_best_starttime = max(time_best + Params.start_time_min, self.t_last_fuse + Params.start_time_spacing)
            self.tier_best = tier_best

    def max_clients_for(self, tier):
        """Maximum players admitted to a single round of waiting pool `tier`."""
        return Params.max_clients

    def _launch_full_pools(self, keys):
        """Start any waiting pools in `keys` that reached their maximum capacity after queue promotions."""
        pending = list(keys)
        while pending:
            key = pending.pop(0)
            pool = self.waiting_pools.get(key)
            if pool is not None and len(pool.pool) >= self.max_clients_for(key):
                self._start_fuse_locked(key, pending)

    def _start_fuse_locked(self, tier, promoted_full=None):
        """Launch Fusion at `tier` while holding `self.lock`, collecting newly full promoted pools."""
        if self.stopping:
            return 0
        max_players = self.max_clients_for(tier)
        chosen_clients = list(self.waiting_pools[tier].pool)[:max_players]

        # Notify that we will start.
        for c in chosen_clients:
            c.start_ev.set()

        # Remove those clients from only the pools they joined (fallback to all pools if untracked).
        touched = {}
        for c in chosen_clients:
            c_pools = getattr(c, '_waiting_pools', None)
            if c_pools is not None:
                for k, pool in c_pools.items():
                    if pool.remove(c):
                        touched[k] = pool
                c._waiting_pools = None
            else:
                for k, pool in self.waiting_pools.items():
                    if pool.remove(c):
                        touched[k] = pool
        for k, pool in touched.items():
            cap = self.max_clients_for(k)
            pool.try_move_from_queue(max_pool=cap)
            if promoted_full is not None and len(pool.pool) >= cap:
                promoted_full.append(k)

        # Update timing info
        self.t_last_fuse = time.monotonic()
        self.reset_timer()

        # Kick off the fusion.
        rng.shuffle(chosen_clients)
        try:
            fusion = self.new_fusion(tier, chosen_clients)
            fusion._owner_server_ref = weakref.ref(self)
            self._active_controllers.add(fusion)
            fusion.start()
        except Exception:
            for c in chosen_clients:
                c.kill('failed to start fusion')
            raise
        return len(chosen_clients)

    def start_fuse(self, tier):
        """ Immediately launch Fusion at the selected tier. """
        with self.lock:
            promoted_full = []
            count = self._start_fuse_locked(tier, promoted_full)
            if promoted_full:
                self._launch_full_pools(promoted_full)
            return count

    def new_fusion(self, tier, clients):
        """ The thread that will run a fusion of these clients, out of the pool `tier`. """
        return FusionController(self.network, tier, clients, self.bindhost, upnp = self.upnp,
                                announcehost = self.announcehost, ssl_context = self.ssl_context)

    def server_hello(self, donation_address):
        """ What a client is told once it has said hello. """
        return pb.ServerHello( num_components = Params.num_components,
                               component_feerate = Params.component_feerate,
                               min_excess_fee = Params.min_excess_fee,
                               max_excess_fee = Params.max_excess_fee,
                               tiers = Params.tiers,
                               donation_address = donation_address
                               )

    def pools_for(self, client, msg):
        """ The waiting pools that a client's JoinPools message asks for, by the key they
        have in self.waiting_pools. KeyError if this server has no such pool. """
        return {t: self.waiting_pools[t] for t in msg.tiers}

    def status_update(self, statuses):
        """ The message that tells a waiting client how its pools are doing. """
        return pb.TierStatusUpdate(statuses = statuses)

    def ip_max_simul_fuse(self, msg):
        """ Maximum simultaneous seats one IP may hold in a fusion pool. """
        return Params.ip_max_simul_fuse

    def on_pools_updated(self):
        """ Optional cleanup hook called under self.lock after a client leaves waiting pools. """

    def new_client_job(self, client):
        client_ip = client.connection.socket.getpeername()[0]

        msg = client.recv('clienthello')
        if msg.version != self.protocol_version:
            client.error("Mismatched protocol version, please upgrade")

        if msg.genesis_hash:
            if msg.genesis_hash != get_current_genesis_hash():
                # For now, msg.genesis_hash is optional and we tolerate it
                # missing. However, if the client declares the genesis_hash, we
                # do indeed disallow them connecting if they are e.g. on testnet
                # and we are mainnet, etc.
                client.error("This server is on a different chain, please switch servers")
        else:
            client.print_error("👀 No genesis hash declared by client, we'll let them slide...")


        if self.stopping:
            return

        donation_address = ''
        if isinstance(self.donation_address, Address):
            donation_address = self.donation_address.to_full_ui_string()

        client.send(self.server_hello(donation_address))

        # We allow a long timeout for clients to choose their pool.
        msg = client.recv('joinpools', timeout=self.joinpools_timeout)
        if len(msg.tiers) == 0:
            client.error("No tiers")
        if len(msg.tags) > 5:
            client.error("Too many tags")

        # Event for signalling us that a pool started.
        start_ev = threading.Event()
        client.start_ev = start_ev

        canon_ip = address_key(client_ip)
        testnet_exempt = self.is_testnet and self.exempt_testnet
        if testnet_exempt or is_loopback_ip(client_ip):
            # localhost is whitelisted to allow unlimited access
            # testnets are whitelisted unless exempt_testnet is disabled
            client.tags = []
        else:
            # Default tag: this canonical IP (IPv4 or IPv6 /64) cannot be present in too many fuses.
            client.tags = [ClientTag(canon_ip, b'', self.ip_max_simul_fuse(msg))]

        for tag in msg.tags:
            if len(tag.id) > 20:
                client.error("Tag id too long")
            if not (0 < tag.limit < 6):
                client.error("Tag limit out of range")
            ip = '' if tag.no_ip else canon_ip
            client.tags.append(ClientTag(ip, tag.id, tag.limit))

        mytierpools = {}
        try:
            add_err = None
            with self.lock:
                if self.stopping:
                    return
                try:
                    mytierpools = self.pools_for(client, msg)
                except KeyError as e:
                    if self.stopping:
                        return
                    add_err = f"Invalid tier selected: {e}"
                except ValidationError as e:
                    if self.stopping:
                        return
                    add_err = e.args[0]
                if add_err is None:
                    mytiers = list(mytierpools)
                    rng.shuffle(mytiers) # shuffle the adding order so that if filling more than one pool, we don't have bias towards any particular tier
                    # add this client to waiting pools
                    for pool in mytierpools.values():
                        res = pool.check_add(client)
                        if res is not None:
                            add_err = res
                            break
                if add_err is None:
                    client._waiting_pools = mytierpools
                    for t in mytiers:
                        pool = mytierpools[t]
                        pool.add(client)
                        if len(pool.pool) >= self.max_clients_for(t):
                            # pool filled up to the maximum size, so start immediately
                            self.start_fuse(t)
                            if start_ev.is_set():
                                return
                            break
                else:
                    self.on_pools_updated()
            if add_err is not None:
                client.error(add_err)

            # we have added to pools, which may have changed the favoured tier
            self.reset_timer()

            inftime = float('inf')
            wait_start = time.monotonic()

            while True:
                wait_expired = False
                with self.lock:
                    if self.stopping or start_ev.is_set():
                        return
                    tnow = time.monotonic()
                    if self.max_wait_time is not None and tnow - wait_start > self.max_wait_time:
                        wait_expired = True
                        # Detach from waiting pools atomically before releasing self.lock so
                        # start_fuse() cannot select an expired client during error transmission.
                        client._waiting_pools = None
                        promoted_full = []
                        any_promoted = False
                        for t, pool in mytierpools.items():
                            if pool.remove(client):
                                cap = self.max_clients_for(t)
                                before_len = len(pool.pool)
                                pool.try_move_from_queue(max_pool=cap)
                                if len(pool.pool) != before_len:
                                    any_promoted = True
                                if len(pool.pool) >= cap:
                                    promoted_full.append(t)
                        if promoted_full:
                            self._launch_full_pools(promoted_full)
                        self.on_pools_updated()
                        if self.tier_best in mytierpools or any_promoted or self.tier_best is None:
                            self.reset_timer()
                    else:
                        # scan through tiers and collect statuses, also check start times.
                        statuses = dict()
                        tfill_thresh = tnow - Params.start_time_max
                        for t, pool in mytierpools.items():
                            if client not in pool.pool:
                                continue
                            status = pb.TierStatusUpdate.TierStatus(players = len(pool.pool), min_players = pool.fill_threshold)

                            remtime = inftime
                            if pool.fill_time is not None:
                                # a non-favoured pool will start eventually
                                remtime = pool.fill_time - tfill_thresh
                            if t == self.tier_best:
                                # this is the favoured pool, can start at a special time
                                remtime = min(remtime, self.tier_best_starttime - tnow)
                            if remtime <= 0:
                                self.start_fuse(t)
                                return
                            elif remtime != inftime:
                                status.time_remaining = round(remtime)
                            statuses[t] = status
                if wait_expired:
                    client.error('waiting timeout')
                client.send(self.status_update(statuses))
                start_ev.wait(2)
        except:
            # Remove client from waiting pools on failure (on success, we are already removed; on stop we don't care.)
            with self.lock:
                client._waiting_pools = None
                promoted_full = []
                any_promoted = False
                for t, pool in mytierpools.items():
                    if pool.remove(client):
                        cap = self.max_clients_for(t)
                        before_len = len(pool.pool)
                        pool.try_move_from_queue(max_pool=cap)
                        if len(pool.pool) != before_len:
                            any_promoted = True
                        if len(pool.pool) >= cap:
                            promoted_full.append(t)
                if promoted_full:
                    self._launch_full_pools(promoted_full)
                self.on_pools_updated()
                if self.tier_best in mytierpools or any_promoted or self.tier_best is None:
                    # we left from best pool or promoted queued clients, so favoured pool may have changed.
                    self.reset_timer()
            raise

class _CollectorTracker:
    def __init__(self, collector, client):
        self.collector = collector
        self.client = client
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self.collector.record_fail(exc_value, client=self.client)


class ResultsCollector:
    # Collect submissions from different sources, with a deadline.
    def __init__(self, num_results, done_on_fail = True):
        self.num_results = int(num_results)
        self.done_on_fail = bool(done_on_fail)
        self.done_ev = threading.Event()
        self.lock = threading.Lock()
        self.results = []
        self.fails = []
        self.failed_clients = set()
        if self.num_results <= 0:
            self.done_ev.set()
    def track(self, client):
        return _CollectorTracker(self, client)
    def __enter__(self, ):
        return self
    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self.record_fail(exc_value)
    def cancel(self):
        self.done_ev.set()
    def record_fail(self, exc_value, client=None):
        with self.lock:
            self.fails.append(exc_value)
            if client is not None:
                self.failed_clients.add(client)
            if self.done_on_fail:
                self.done_ev.set()
            elif len(self.fails) + len(getattr(self, 'results', ())) >= self.num_results:
                self.done_ev.set()
    def gather(self, *, deadline):
        remtime = deadline - time.monotonic()
        self.done_ev.wait(max(0., remtime))
        with self.lock:
            ret = self.results
            del self.results
            return ret
    def add(self, result):
        with self.lock:
            try:
                self.results.append(result)
            except AttributeError:
                return False
            else:
                if len(self.fails) + len(self.results) >= self.num_results:
                    self.done_ev.set()
                return True

class FusionController(threading.Thread, PrintError):
    """ This controls the Fusion rounds running from server side. """
    max_rounds = None       # optional cap on consecutive failed rounds (None = unlimited, alpha13 default)
    max_false_blames = None # optional cap on verified-valid blockchain blames per client per round

    def __init__(self, network, tier, clients, bindhost, upnp = None, announcehost = None,
                 ssl_context = None):
        super().__init__(name="FusionController")
        self.network = network
        self.tier = tier
        self.clients = list(clients)
        self.bindhost = bindhost
        self.upnp = upnp
        self.announcehost = announcehost
        self.ssl_context = ssl_context
        self.daemon = True
        self._stop_ev = threading.Event()
        self._op_lock = threading.RLock()
        self._covert_server = None
        self._active_collector = None

    def mark_stopping(self):
        """Mark this controller as stopping without blocking (safe under FusionServer.lock)."""
        self._stop_ev.set()

    def _check_stopped(self):
        if self._stop_ev.is_set():
            raise FusionError('server stopped')

    def _sleep_until(self, deadline):
        remtime = deadline - time.monotonic()
        if remtime > 0:
            if self._stop_ev.wait(remtime):
                raise FusionError('server stopped')
        self._check_stopped()

    def _gather(self, collector, *, deadline):
        self._active_collector = collector
        try:
            self._check_stopped()
            res = collector.gather(deadline = deadline)
            self._check_stopped()
            return res
        finally:
            if self._active_collector is collector:
                self._active_collector = None

    def stop(self, reason='server stopped'):
        """Interrupt warmup/round execution, tear down any covert listener, and serialize with broadcast."""
        self._stop_ev.set()
        collector = getattr(self, '_active_collector', None)
        if collector is not None:
            collector.cancel()
        cov = self._covert_server
        if cov is not None:
            cov.stop(reason)
        for c in list(self.clients):
            try:
                c.kill(reason, immediate=True)
            except TypeError:
                c.kill(reason)
        op_lock = getattr(self, '_op_lock', None)
        if op_lock is not None:
            with op_lock:
                pass

    # --- Protocol hooks (overridden by TokenFusionController) ---

    def new_covert_server(self):
        return CovertServer(self.bindhost, upnp = self.upnp, ssl_context = self.ssl_context)

    def fusion_begin(self, covert_domain, covert_port, begin_time):
        """ The message that starts the fusion for its players, and the hash that the
        session hashes of its rounds are built on. """
        covert_ssl = self.ssl_context is not None
        return (pb.FusionBegin(tier = self.tier,
                               covert_domain = covert_domain,
                               covert_port = covert_port,
                               covert_ssl = covert_ssl,
                               server_time = begin_time),
                calc_initial_hash(self.tier, covert_domain, covert_port, covert_ssl, begin_time))

    def check_playercommit(self, msg):
        return check_playercommit(msg, Params.min_excess_fee, Params.max_excess_fee, Params.num_components)

    def check_component_list(self, all_components, skip_signatures):
        """ A last look at the collected components before they are shared. Nothing here.
        (TODO : Check the inputs and outputs to see if we even have reasonable privacy
        with what we have.) """

    def find_duplicate_outpoints(self, all_components):
        """ Return set of duplicated (prev_txid, prev_index) outpoints that should trigger blame before signing. """
        return set()

    def duplicate_outpoint_counts(self, all_components):
        """ Return {(prev_txid, prev_index): count} for every duplicated outpoint in all_components. """
        return {op: 2 for op in self.find_duplicate_outpoints(all_components)}

    def tx_from_components(self, all_components, session_hash):
        return tx_from_components(all_components, session_hash)

    def tx_sighash(self, tx, i):
        return sha256(sha256(bytes.fromhex(tx.serialize_preimage(i, 0x41, use_cache = True))))

    def tx_sighash_type(self):
        return 0x41

    def validate_blame(self, blame, encproof, src_commit_blob, dest_commit_blob, all_components, bad_components):
        return validate_blame(blame, encproof, src_commit_blob, dest_commit_blob, all_components, bad_components, Params.component_feerate)

    def check_input(self, inpcomp, timeout=5):
        check_input_electrumx(self.network, inpcomp, timeout=timeout)

    # ---

    def sendall(self, msg, timeout = Protocol.STANDARD_TIMEOUT):
        for client in self.clients:
            client.addjob(clientjob_send, msg, timeout)

    def abandon(self, reason):
        """End the fusion cleanly for all remaining live players."""
        for c in self.clients:
            c.kill(reason)
        raise FusionError(reason)

    def check_client_count(self,):
        self._check_stopped()
        live = tuple(c for c in self.clients if not c.dead)
        if len(live) < Params.min_safe_clients:
            self._check_stopped()
            for c in live:
                c.kill("too few remaining live players")
            raise FusionError("too few remaining live players")

    def run (self, ):
        self.print_error(f'Starting fusion with {len(self.clients)} players at tier={self.tier}')
        covert_server = None
        try:
            if self._stop_ev.is_set():
                raise FusionError('server stopped')
            covert_server = self.new_covert_server()
            self._covert_server = covert_server
            owner_ref = getattr(self, '_owner_server_ref', None)
            owner_srv = owner_ref() if owner_ref is not None else None
            if owner_srv is not None:
                with owner_srv.lock:
                    owner_srv._covert_servers.add(covert_server)
            if self._stop_ev.is_set():
                raise FusionError('server stopped')
            annhost = covert_server.host if self.announcehost is None else self.announcehost
            annhost_b = annhost.encode('ascii')
            annport = covert_server.port
            covert_server.noisy = Params.noisy
            covert_server.start()

            self.print_error(f'Covert server started @ {covert_server.host}:{covert_server.port} (announcing as: {annhost_b}:{annport})')

            begin_time = round(time.time())
            begin, self.last_hash = self.fusion_begin(annhost_b, annport, begin_time)
            self.sendall(begin)

            if self._stop_ev.wait(Protocol.WARMUP_TIME):
                raise FusionError('server stopped')

            # repeatedly run rounds until successful or exception
            round_num = 0
            while True:
                self._check_stopped()
                covert_server.reset()
                # Clean up dead clients
                self.clients = [c for c in self.clients if not c.dead]
                self.check_client_count()
                round_num += 1
                if self.max_rounds is not None and round_num > self.max_rounds:
                    self._check_stopped()
                    self.abandon("too many failed rounds")
                if self.run_round(covert_server):
                    break
                self._check_stopped()
                self.clients = [c for c in self.clients if not c.dead]
                self.check_client_count()
                if self.max_rounds is not None and round_num >= self.max_rounds:
                    self._check_stopped()
                    self.abandon("too many failed rounds")
                self._check_stopped()
                self.sendall(pb.RestartRound())

            self.print_error('Ended successfully!')
        except FusionError as e:
            self.print_error(f"Ended with error: {e}")
        except Exception as e:
            self.print_error('Failed with exception!')
            traceback.print_exc(file=sys.stderr)
            for c in self.clients:
                c.addjob(clientjob_goodbye, 'internal server error')
        finally:
            try:
                if covert_server is not None:
                    covert_server.stop()
                    while (getattr(covert_server, 'is_alive', lambda: False)()
                           and threading.current_thread() is not covert_server):
                        covert_server.join(timeout=3.0)
                        if not isinstance(covert_server, threading.Thread):
                            break
                    # Transfer any still-alive covert/control handler threads to the owning server
                    # BEFORE clearing self._covert_server so shutdown draining never loses them.
                    with getattr(covert_server, 'lock', threading.RLock()):
                        cov_handlers = list(getattr(covert_server, 'spawned_clients', ()))
                    live_handlers = [h for h in cov_handlers + list(self.clients)
                                     if getattr(h, 'is_alive', lambda: False)()]
                    if live_handlers:
                        owner_ref = getattr(self, '_owner_server_ref', None)
                        owner_srv = owner_ref() if owner_ref is not None else None
                        if owner_srv is not None and hasattr(owner_srv, '_retain_live_handlers'):
                            owner_srv._retain_live_handlers(live_handlers)
                        else:
                            self._surviving_handlers = set(live_handlers)
            finally:
                self._covert_server = None
        for c in self.clients:
            c.addjob(clientjob_goodbye, None)
        self.clients = [] # gc

    def kick_missing_clients(self, goodclients, reason = None):
        baddies = set(self.clients).difference(goodclients)
        for c in baddies:
            c.kill(reason)

    def run_round(self, covert_server):
        covert_priv, covert_Upub, covert_Cpub = gen_keypair()
        round_pubkey = covert_Cpub

        # start to accept covert components
        covert_server.start_components(round_pubkey, Params.component_feerate)

        # generate blind nonces (slow!)
        for c in self.clients:
            c.blinds = [schnorr.BlindSigner() for _co in range(Params.num_components)]

        lock = threading.Lock()
        seen_salthashes = set()

        # Send start message to players; record the time we did this
        round_time = round(time.time())

        collector = ResultsCollector(len(self.clients), done_on_fail = False)
        def client_start(c, collector):
            with collector:
                c.send(pb.StartRound(round_pubkey = round_pubkey,
                                     blind_nonce_points = [b.get_R() for b in c.blinds],
                                     server_time = round_time
                                     ))
                msg = c.recv('playercommit')

                commit_messages = self.check_playercommit(msg)

                newhashes = set(m.salted_component_hash for m in commit_messages)
                if len(newhashes) != len(commit_messages):
                    c.error('duplicate component commitment')
                with lock:
                    if not seen_salthashes.isdisjoint(newhashes):
                        c.error('duplicate component commitment')
                    seen_salthashes.update(newhashes)

                # Initialize per-round commitment fields before publishing to collector so
                # the controller sees them as soon as gather() wakes up.
                c.blind_sig_requests = msg.blind_sig_requests
                c.random_number_commitment = msg.random_number_commitment
                if not collector.add((c, msg.initial_commitments, msg.excess_fee)):
                    c.error("late commitment")

        for client in self.clients:
            client.addjob(client_start, collector)

        # Record the time that we sent 'startround' message to players; this
        # will form the basis of our covert timeline.
        covert_T0 = time.monotonic()
        self.print_error(f"startround sent at {time.time()}; accepting covert components")

        # Await commitment messages then process results
        results = self._gather(collector, deadline = covert_T0 + Protocol.TS_EXPECTING_COMMITMENTS)

        # Filter clients who didn't manage to give a good commitment.
        prev_client_count = len(self.clients)
        self.clients = [c for c, _, _ in results]
        self.check_client_count()
        self.print_error(f"got commitments from {len(self.clients)} clients (dropped {prev_client_count - len(self.clients)})")

        total_excess_fees = sum(f for _,_,f in results)
        # Generate scrambled commitment list, but remember exactly where each commitment originated.
        commitment_master_list = [(commit, ci, cj) for ci, (_, commitments, _) in enumerate(results) for cj,commit in enumerate(commitments)]
        rng.shuffle(commitment_master_list)
        all_commitments = tuple(commit for commit,ci,cj in commitment_master_list)

        # Send blind signatures
        for c in self.clients:
            scalars = [b.sign(covert_priv, e) for b,e in zip(c.blinds, c.blind_sig_requests)]
            c.addjob(clientjob_send, pb.BlindSigResponses(scalars = scalars))
            del c.blinds, c.blind_sig_requests
        del results, collector

        # Sleep a bit before uploading commitments, as clients are doing this.
        self._sleep_until(covert_T0 + Protocol.T_START_COMPS)

        # Upload the full commitment list; we're a bit generous with the timeout but that's OK.
        self.sendall(pb.AllCommitments(initial_commitments = all_commitments),
                     timeout=Protocol.TS_EXPECTING_COVERT_SIGNATURES)

        # Sleep until end of covert components phase
        remtime = covert_T0 + Protocol.TS_EXPECTING_COVERT_COMPONENTS - time.monotonic()
        assert remtime > 0, "timings set up incorrectly"
        self._sleep_until(covert_T0 + Protocol.TS_EXPECTING_COVERT_COMPONENTS)

        component_master_list = list(covert_server.end_components().items())
        self.print_error(f"ending covert component acceptance. {len(component_master_list)} received.")

        # Sort the components & contribs list, then separate it out.
        component_master_list.sort(key=lambda x:x[1][0])
        all_components = [comp for comp, (sort_key, contrib) in component_master_list]
        component_contribs = [contrib for comp, (sort_key, contrib) in component_master_list]
        del component_master_list

        # Do some preliminary checks to see whether we should just skip the
        # signing phase and go directly to blame, or maybe even restart / end
        # without sharing components.

        skip_signatures = False
        if len(all_components) != len(self.clients)*Params.num_components:
            skip_signatures = True
            self.print_error("problem detected: too few components submitted")
        if total_excess_fees != sum(component_contribs):
            skip_signatures = True
            self.print_error("problem detected: excess fee mismatch")
        duplicate_counts = self.duplicate_outpoint_counts(all_components)
        duplicate_outpoints = set(duplicate_counts)
        if duplicate_outpoints:
            skip_signatures = True
            self.print_error(f"problem detected: duplicate input outpoints ({len(duplicate_outpoints)})")

        self.last_hash = session_hash = calc_round_hash(self.last_hash, round_pubkey, round_time, all_commitments, all_components)

        self.check_component_list(all_components, skip_signatures)

        bad_components = set()
        pre_blame_dead = {c for c in self.clients if c.dead}
        ###
        if skip_signatures:
            self.print_error("skipping covert signature acceptance")
            self.sendall(pb.ShareCovertComponents(components = all_components, skip_signatures = True))
        else:
            self.print_error("starting covert signature acceptance")

            tx, input_indices = self.tx_from_components(all_components, session_hash)

            sighashes = [self.tx_sighash(tx, i) for i in range(len(tx.inputs()))]
            pubkeys = [bytes.fromhex(inp['pubkeys'][0]) for inp in tx.inputs()]

            covert_server.start_signatures(sighashes,pubkeys)

            self.sendall(pb.ShareCovertComponents(components = all_components, session_hash = session_hash))

            # Sleep until end of covert signatures phase
            remtime = covert_T0 + Protocol.TS_EXPECTING_COVERT_SIGNATURES - time.monotonic()
            if remtime < 0:
                # really shouldn't happen, we had plenty of time
                raise FusionError("way too slow")
            self._sleep_until(covert_T0 + Protocol.TS_EXPECTING_COVERT_SIGNATURES)

            signatures = list(covert_server.end_signatures())
            self._check_stopped()
            missing_sigs = len([s for s in signatures if s is None])

            ###
            self.print_error(f"ending covert signature acceptance. {missing_sigs} missing :{'(' if missing_sigs else ')'}")

            # mark all missing-signature components as bad.
            bad_inputs = set(i for i,sig in enumerate(signatures) if sig is None)

            # further, search for duplicated inputs (matching prevout regardless of claimed pubkey).
            prevout_spenders = defaultdict(list)
            for i, inp in enumerate(tx.inputs()):
                prevout_spenders[(inp['prevout_hash'], inp['prevout_n'])].append(i)
            for prevout, spenders in prevout_spenders.items():
                if len(spenders) == 1:
                    continue
                self.print_error(f"multi-spend of {prevout} detected")
                # If exactly one of the inputs is signed, we don't punish him
                # because he's the honest guy and all the other components were
                # just imposters who didn't have private key. If more than one
                # signed, then it's malicious behaviour!
                if sum((signatures[i] is not None) for i in spenders) != 1:
                    bad_inputs.update(spenders)

            if bad_inputs:
                bad_components.update(input_indices[i] for i in bad_inputs)
            else:
                self._check_stopped()
                sighash_hex = f'{self.tx_sighash_type():02x}'
                for i, (inp, sig) in enumerate(zip(tx.inputs(), signatures)):
                    inp['signatures'][0] = sig.hex() + sighash_hex

                assert tx.is_complete()
                txid = tx.txid()

                # Serialize the final stop check and broadcast dispatch with FusionController.stop()
                # so shutdown cannot finish before a broadcast begins or begin a broadcast after stop.
                broadcast_ok = False
                with self._op_lock:
                    self._check_stopped()
                    self.print_error("completed the transaction! " + txid)
                    try:
                        self.network.broadcast_transaction2(tx, timeout=3)
                    except ServerError as e:
                        nice_msg, = e.args
                        self.print_error(f"could not broadcast the transaction! {nice_msg}")
                    except TimeoutException:
                        self.print_error("timed out while trying to broadcast transaction! misconfigured?")
                        # This probably indicates misconfiguration since fusion server ought
                        # to have a good connection to the EC server. Report this back to clients
                        # as an 'internal server error'.
                        raise
                    else:
                        broadcast_ok = True
                if broadcast_ok:
                    self.print_error("broadcast was successful!")
                    # Give our transaction a small head start in relaying, before sharing the
                    # signatures. This makes it slightly harder for one of the players to
                    # broadcast a malleated version by re-signing one of their inputs.
                    self._stop_ev.wait(2)
                    self.sendall(pb.FusionResult(ok = True, txsignatures = signatures))
                    return True

            self.sendall(pb.FusionResult(ok = False, bad_components = sorted(bad_components)))

        ###
        self.print_error(f"entering blame phase. bad components: {bad_components}")

        if len(self.clients) < 2:
            # Sanity check for testing -- the proof sharing thing doesn't even make sense with one player.
            for c in self.clients:
                c.kill('blame yourself!')
                return

        # scan the commitment list and note where each client's commitments ended up
        client_commit_indexes = [[None]*Params.num_components for _ in self.clients]
        for i, (commit, ci, cj) in enumerate(commitment_master_list):
            client_commit_indexes[ci][cj] = i

        collector = ResultsCollector(len(self.clients), done_on_fail = False)
        proof_err_lock = threading.Lock()
        malformed_proof_clients = set()
        def client_get_proofs(client, collector):
            with collector.track(client):
                msg = client.recv('myproofslist')
                seed = msg.random_number
                if sha256(seed) != client.random_number_commitment:
                    with proof_err_lock:
                        malformed_proof_clients.add(client)
                    client.error("seed did not match commitment")
                proofs = msg.encrypted_proofs
                if len(proofs) != Params.num_components:
                    with proof_err_lock:
                        malformed_proof_clients.add(client)
                    client.error("wrong number of proofs")
                if any(len(p) > 200 for p in proofs):
                    with proof_err_lock:
                        malformed_proof_clients.add(client)
                    client.error("too-long proof")  # they should only be 129 bytes long.

                # generate the possible destinations list (all commitments, but leaving out the originating client's commitments).
                myindex = self.clients.index(client)
                possible_commitment_destinations = [(ci,cj) for commit, ci, cj in commitment_master_list if ci != myindex]
                N = len(possible_commitment_destinations)
                assert N == len(all_commitments) - Params.num_components

                # calculate the randomly chosen destinations, same way as client did.
                relays = []
                for i, proof in enumerate(proofs):
                    dest_client_idx, dest_key_idx = possible_commitment_destinations[rand_position(seed, N, i)]
                    src_commitment_idx = client_commit_indexes[myindex][i]
                    relays.append((proof, src_commitment_idx, dest_client_idx, dest_key_idx))
                if not collector.add((client, relays)):
                    client.error("late proofs")
        for client in self.clients:
            if not client.addjob(client_get_proofs, collector):
                collector.record_fail(FusionError('client gone before proofs'), client=client)
        results = self._gather(collector, deadline = time.monotonic() + Protocol.STANDARD_TIMEOUT)

        # Now, repackage the proofs according to destination.
        proofs_to_relay = [list() for _ in self.clients]
        for src_client, relays in results:
            for proof, src_commitment_idx, dest_client_idx, dest_key_idx in relays:
                proofs_to_relay[dest_client_idx].append((proof, src_commitment_idx, dest_key_idx, src_client))

        proof_senders = {src_client for src_client, _ in results}
        if skip_signatures and getattr(self, '_blame_input_floor_ambiguous', False):
            # When total submitted inputs cannot establish that every multi-input honest client
            # met its MIN_BLAME_FOREIGN_PLAYERS foreign-input floor, an honest client may legally
            # disconnect without revealing MyProofsList. Abandon neutrally instead of striking.
            missing_live = [c for c in self.clients if c not in proof_senders and c not in pre_blame_dead]
            if missing_live:
                with proof_err_lock:
                    malformed = set(malformed_proof_clients)
                if any(c not in malformed for c in missing_live):
                    self.abandon('ambiguous pre-blame input floor')
        for c in self.clients:
            if c not in proof_senders and not c.dead:
                c.kill('did not submit proofs')
        live_clients = len(proof_senders)
        collector = ResultsCollector(live_clients, done_on_fail = False)
        blame_lock = threading.Lock()
        blame_closed = False
        blame_senders = set()
        pending_kills = []  # (target_client, reason) applied centrally after gather closes
        dup_claimants = defaultdict(lambda: defaultdict(set))  # (prev_txid, prev_index) -> {src_client: {src_commitment_idx}}
        max_false_blames = self.max_false_blames
        blame_deadline = time.monotonic() + Protocol.STANDARD_TIMEOUT + Protocol.BLAME_VERIFY_TIME * 2

        def queue_kill(target, reason):
            with blame_lock:
                if blame_closed or time.monotonic() >= blame_deadline:
                    return False
                pending_kills.append((target, reason))
                return True

        def client_get_blames(client, myindex, proofs, collector):
            with collector.track(client):
                # an in-place sort by source commitment idx removes ordering correlations about which client sent which proof
                proofs.sort(key = lambda x:x[1])
                client.send(pb.TheirProofsList(proofs = [
                                    dict(encrypted_proof=x, src_commitment_idx=y, dst_key_idx=z)
                                    for x,y,z, _ in proofs]))
                msg = client.recv('blames', timeout = Protocol.STANDARD_TIMEOUT + Protocol.BLAME_VERIFY_TIME)
                with blame_lock:
                    if blame_closed or time.monotonic() >= blame_deadline:
                        return
                    blame_senders.add(client)

                # More than one blame per proof is malicious. Boot client
                # immediately since client may be trying to DoS us by
                # making us check many inputs against blockchain.
                if len(msg.blames) > len(proofs):
                    queue_kill(client, 'too many blames')
                    collector.add(None)
                    return
                if len(set(blame.which_proof for blame in msg.blames)) != len(msg.blames):
                    queue_kill(client, 'multiple blames point to same proof')
                    collector.add(None)
                    return

                # Note, the rest of this function might run for a while if many
                # checks against blockchain need to be done, perhaps even still
                # running after run_round has exited. All state mutations and kill
                # decisions therefore go through blame_lock and are rejected once
                # blame_closed is set or blame_deadline passes.
                # Pass 1 (local crypto only): validate every blame and record all duplicate
                # attributions BEFORE doing potentially blocking ElectrumX lookups.
                to_lookup = []
                for blame in msg.blames:
                    try:
                        encproof, src_commitment_idx, dest_key_idx, src_client = proofs[blame.which_proof]
                    except IndexError:
                        if not queue_kill(client, f'bad proof index {blame.which_proof} / {len(proofs)}'):
                            break
                        continue
                    src_commit_blob, src_commit_client_idx, _ = commitment_master_list[src_commitment_idx]
                    dest_commit_blob = all_commitments[client_commit_indexes[myindex][dest_key_idx]]

                    try:
                        ret = self.validate_blame(blame, encproof, src_commit_blob, dest_commit_blob, all_components, bad_components)
                    except ValidationError as e:
                        self.print_error("got bad blame; claimed reason was: "+repr(blame.blame_reason))
                        if not queue_kill(client, f'bad blame message: {e} (you claimed: {blame.blame_reason!r})'):
                            break
                        continue

                    if isinstance(ret, str):
                        self.print_error(f"verified a bad proof (for {src_commitment_idx}): {ret}")
                        if not queue_kill(src_client, f'bad proof (for {src_commitment_idx}): {ret}'):
                            break
                        continue

                    assert ret, 'expecting input component'
                    op = (ret.prev_txid, ret.prev_index)
                    outpoint = ret.prev_txid[::-1].hex() + ':' + str(ret.prev_index)
                    if op in duplicate_outpoints:
                        with blame_lock:
                            if blame_closed or time.monotonic() >= blame_deadline:
                                break
                            seen_idxs = dup_claimants[op][src_client]
                            seen_idxs.add(src_commitment_idx)
                            if len(seen_idxs) >= 2:
                                self.print_error(f"blaming[{src_commitment_idx}] for duplicate input: {outpoint}")
                                pending_kills.append((src_client, f'duplicate input outpoint ({outpoint})'))
                    to_lookup.append((ret, op, outpoint, src_commitment_idx, src_client))

                # Pass 2: perform ElectrumX lookups for validated input blames.
                false_blames = 0
                for ret, op, outpoint, src_commitment_idx, src_client in to_lookup:
                    if src_client.dead:
                        continue
                    rem = blame_deadline - time.monotonic()
                    if rem <= 0:
                        self.print_error(f"blame verification deadline reached before checking {outpoint}")
                        break
                    try:
                        self.check_input(ret, timeout=min(5.0, rem))
                    except ValidationError as e:
                        reason = f'{e.args[0]} ({outpoint})'
                        self.print_error(f"blaming[{src_commitment_idx}] for bad input: {reason}")
                        with blame_lock:
                            if blame_closed or time.monotonic() >= blame_deadline:
                                break
                            pending_kills.append((src_client, 'you provided a bad input: ' + reason))
                        continue
                    except Exception as e:
                        self.print_error(f"player indicated bad input but checking failed with exception {repr(e)}  ({outpoint})")
                    else:
                        if op in duplicate_outpoints:
                            continue
                        with blame_lock:
                            if blame_closed or time.monotonic() >= blame_deadline:
                                break
                        self.print_error(f"player indicated bad input but it was fine ({outpoint})")
                        false_blames += 1
                        if max_false_blames is not None and false_blames >= max_false_blames:
                            queue_kill(client, 'too many false blockchain blames')
                            break

                # we aren't collecting any results, rather just marking that
                # 'checking finished' so that if all blames are checked, we
                # can start next round right away.
                collector.add(None)

        for idx, (client, proofs) in enumerate(zip(self.clients, proofs_to_relay)):
            if client in proof_senders:
                if not client.addjob(client_get_blames, idx, proofs, collector):
                    collector.record_fail(FusionError('client gone before blame'), client=client)
        _ = self._gather(collector, deadline = blame_deadline)

        # Close blame recording under blame_lock before applying accepted kills centrally so
        # no late worker can mutate state or terminate a client after gather returns.
        with blame_lock:
            blame_closed = True
            kills_snapshot = list(pending_kills)
            blame_senders_snapshot = set(blame_senders)
            claimants_snapshot = (
                {op: {c: set(idxs) for c, idxs in claimants.items()} for op, claimants in dup_claimants.items()}
                if duplicate_outpoints else {}
            )

        for proof_sender in proof_senders:
            if proof_sender not in blame_senders_snapshot and not proof_sender.dead:
                proof_sender.kill('did not submit blames')

        with collector.lock:
            failed_blame_clients = list(collector.failed_clients)
        for failed_client in failed_blame_clients:
            if not failed_client.dead:
                failed_client.kill('disconnected during blame')

        for target, reason in kills_snapshot:
            if not target.dead:
                target.kill(reason)

        if duplicate_outpoints:
            # Count exact submitted occurrences vs positively attributed eliminated occurrences
            # per duplicated outpoint so 3+ claimants or missing proofs never mask unresolved
            # surviving duplicates. Snapshot dead set before _check_stopped().
            dead_snapshot = {c for c in self.clients if c.dead}
            unresolved = any(
                duplicate_counts[op] - sum(len(idxs) for c, idxs in claimants_snapshot.get(op, {}).items() if c in dead_snapshot) > 1
                for op in duplicate_outpoints
            )
            if unresolved:
                self._check_stopped()
                self.abandon('unresolved duplicate input outpoint')


class CovertClientThread(ClientHandlerThread):
    def recv(self, *expected_msg_names, timeout=None):
        submsg, mtype = recv_pb(self.connection, pb.CovertMessage, *expected_msg_names, timeout=timeout)
        return submsg, mtype

    def send(self, submsg, timeout=None):
        send_pb(self.connection, pb.CovertResponse, submsg, timeout=timeout)

    def send_ok(self,):
        self.send(pb.OK(), timeout=5)

    def send_error(self, msg):
        self.send(pb.Error(message = msg), timeout=5)

    def error(self, msg):
        self.send_error(msg)
        raise FusionError(f'Rejected client: {msg}')


class CovertServer(GenericServer):
    """
    Server for covert submissions. How it works:
    - Launch the server at any time. By default, will bind to an ephemeral port.
    - Before start of covert components phase, call start_components.
    - To signal the end of covert components phase, owner calls end_components, which returns a dict of {component: contrib}, where contrib is (+- amount - fee).
    - Before start of covert signatures phase, owner calls start_signatures.
    - To signal the end of covert signatures phase, owner calls end_signatures, which returns a list of signatures (which will have None at positions of missing signatures).
    - To reset the server for a new round, call .reset(); to kill all connections, call .stop().
    """
    max_pings = None  # optional per-socket covert ping cap (None = unlimited, alpha13 default)

    def __init__(self, bindhost, port=0, upnp = None, ssl_context = None):
        super().__init__(bindhost, port, CovertClientThread, upnp = upnp, ssl_context = ssl_context)
        self.round_pubkey = None
        self._phase_gen = 0

    def start_components(self, round_pubkey, feerate):
        with self.lock:
            self._phase_gen += 1
            self.components = dict()
            self.feerate = feerate
            self.round_pubkey = round_pubkey
            for c in list(self.spawned_clients):
                c.got_submit_gen = None

    def end_components(self):
        with self.lock:
            self._phase_gen += 1
            ret = self.components
            del self.components
        return ret

    def start_signatures(self, sighashes, pubkeys):
        num_inputs = len(sighashes)
        assert num_inputs == len(pubkeys)
        with self.lock:
            self._phase_gen += 1
            self.signatures = [None]*num_inputs
            self.sighashes = sighashes
            self.pubkeys = pubkeys
            for c in list(self.spawned_clients):
                c.got_submit_gen = None

    def end_signatures(self):
        with self.lock:
            self._phase_gen += 1
            ret = self.signatures
            del self.signatures
        return ret

    def reset(self):
        with self.lock:
            self._phase_gen += 1
            for attr in ('round_pubkey', 'components', 'feerate', 'sighashes', 'pubkeys', 'signatures'):
                try:
                    delattr(self, attr)
                except AttributeError:
                    pass

    def check_component(self, msg, round_pubkey, feerate):
        """ Validate a covert component and return (sort_key, contribution). """
        return check_covert_component(msg, round_pubkey, feerate)

    def new_client_job(self, client):
        if Params.limit_covert_frames:
            limit_covert_frames(client.connection)
        client.got_submit_gen = None
        pings = 0
        while True:
            msg, mtype = client.recv('component', 'signature', 'ping', timeout = COVERT_CLIENT_TIMEOUT)
            if mtype == 'ping':
                pings += 1
                if self.max_pings is not None and pings > self.max_pings:
                    client.error('too many pings')
                continue

            if mtype == 'component':
                err_msg = None
                with self.lock:
                    phase_gen = self._phase_gen
                    if client.got_submit_gen == phase_gen:
                        err_msg = 'multiple submission in same phase'
                    else:
                        try:
                            round_pubkey = self.round_pubkey
                            feerate = self.feerate
                            _ = self.components
                        except AttributeError:
                            err_msg = 'component submitted at wrong time'
                if err_msg is not None:
                    client.error(err_msg)
                sort_key, contrib = self.check_component(msg, round_pubkey, feerate)

                with self.lock:
                    if self._phase_gen != phase_gen:
                        err_msg = 'component submitted at wrong time'
                    else:
                        try:
                            self.components[msg.component] = (sort_key, contrib)
                        except AttributeError:
                            err_msg = 'component submitted at wrong time'
                        else:
                            client.got_submit_gen = phase_gen
                if err_msg is not None:
                    client.error(err_msg)

            else:
                assert mtype == 'signature'
                err_msg = None
                with self.lock:
                    phase_gen = self._phase_gen
                    if client.got_submit_gen == phase_gen:
                        err_msg = 'multiple submission in same phase'
                    else:
                        try:
                            sighash = self.sighashes[msg.which_input]
                            pubkey = self.pubkeys[msg.which_input]
                            existing_sig = self.signatures[msg.which_input]
                        except AttributeError:
                            err_msg = 'signature submitted at wrong time'
                        except IndexError:
                            raise ValidationError('which_input too high')
                if err_msg is not None:
                    client.error(err_msg)

                sig = msg.txsignature
                if len(sig) != 64:
                    raise ValidationError('signature length is wrong')

                # It might be we already have this signature. This is fine
                # since it might be a resubmission after ack failed delivery,
                # but we don't allow it to consume our CPU power.

                if sig != existing_sig:
                    if not schnorr.verify(pubkey, sig, sighash):
                        raise ValidationError('bad transaction signature')
                    with self.lock:
                        if self._phase_gen != phase_gen:
                            err_msg = 'signature submitted at wrong time'
                        else:
                            try:
                                cur_sig = self.signatures[msg.which_input]
                            except AttributeError:
                                err_msg = 'signature submitted at wrong time'
                            else:
                                if cur_sig and cur_sig != sig:
                                    # We received a distinct valid signature. This is not
                                    # allowed and we break the connection as a result.
                                    # Note that we could have aborted earlier but this
                                    # way third parties can't abuse us to find out the
                                    # timing of a given input's signature submission.
                                    raise ValidationError('conflicting valid signature')
                                self.signatures[msg.which_input] = sig
                                client.got_submit_gen = phase_gen
                    if err_msg is not None:
                        client.error(err_msg)
                else:
                    with self.lock:
                        if self._phase_gen != phase_gen:
                            err_msg = 'signature submitted at wrong time'
                        else:
                            client.got_submit_gen = phase_gen
                    if err_msg is not None:
                        client.error(err_msg)

            client.send_ok()
