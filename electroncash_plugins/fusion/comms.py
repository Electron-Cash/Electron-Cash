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
Protobuf communications system and a generic server+client
"""
import errno
import ipaddress
import queue
import selectors
import socket
import ssl
import sys
import threading
import time
import traceback

from . import fusion_pb2 as pb
from .connection import Connection, BadFrameError
from .util import FusionError
from .validation import ValidationError
from google.protobuf.message import DecodeError

from weakref import WeakSet

from electroncash import networks
from electroncash.util import PrintError

# Make a small patch to the generated protobuf:
# We have some "outer" message types that simply contain a "oneof", with various
# submessages having unique types. So, we create an inverse mapping here from the
# submessage's type (its MessageDescriptor) to the field name.
for mtype in pb.ClientMessage, pb.ServerMessage, pb.CovertMessage, pb.CovertResponse:
    mtype._messagedescriptor_names = {d.message_type : n for n,d in mtype.DESCRIPTOR.fields_by_name.items()}

def _parse_ip(ip):
    addr = ipaddress.ip_address(ip.split('%')[0])
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def address_key(ip):
    """Canonical per-IP accounting key: IPv4 address or IPv6 /64 prefix."""
    addr = _parse_ip(ip)
    if addr.version == 4:
        return str(addr)
    return str(ipaddress.IPv6Address(int(addr) >> 64 << 64)) + '/64'


def is_loopback_ip(ip):
    """Return True if ip (including IPv4-mapped IPv6) is a loopback address."""
    return _parse_ip(ip).is_loopback


def send_pb(connection, pb_class, submsg, timeout=None):
    # Wrap the submessage into an outer message.
    # note - _messagedescriptor_names is patched in, see above
    fieldname = pb_class._messagedescriptor_names[submsg.DESCRIPTOR]
    msg = pb_class(**{fieldname: submsg})
    msgbytes = msg.SerializeToString()
    try:
        connection.send_message(msgbytes, timeout=timeout)
    except ConnectionError as e:
        raise FusionError('connection closed by remote') from e
    except socket.timeout as e:
        raise FusionError('timed out during send') from e
    except OSError as exc:
        raise FusionError('Communications error: {}: {}'.format(type(exc).__name__, exc)) from exc
    # Other exceptions propagate up

def recv_pb(connection, pb_class, *expected_field_names, timeout=None):
    try:
        blob = connection.recv_message(timeout = timeout)
    except ConnectionError as e:
        raise FusionError('connection closed by remote') from e
    except BadFrameError as e:
        raise FusionError('corrupted communication: ' + e.args[0]) from e
    except socket.timeout as e:
        raise FusionError('timed out during receive') from e
    except OSError as exc:
        if exc.errno == 9:
            raise FusionError('connection closed by local') from exc
        else:
            raise FusionError('Communications error: {}: {}'.format(type(exc).__name__, exc)) from exc
    # Other exceptions propagate up

    msg = pb_class()
    try:
        msg.ParseFromString(blob)
    except DecodeError as e:
        raise FusionError('message decoding error') from e

    if not msg.IsInitialized():
        raise FusionError('incomplete message received')

    mtype = msg.WhichOneof('msg')
    if mtype is None:
        raise FusionError('unrecognized message')
    submsg = getattr(msg, mtype)

    if mtype not in expected_field_names:
        raise FusionError('got {} message, expecting {}'.format(mtype, expected_field_names))

    return submsg, mtype

_last_genesis_cache = (None, None)
def get_current_genesis_hash() -> bytes:
    """Returns the genesis_hash of this Electron Cash install's current chain.
    Note that it detects if the chain has changed, and otherwise caches the raw
    32-bytes value.  This is suitable for putting into the ClientHello message.
    Both server and client call this function."""
    global _last_genesis_cache
    net = networks.net
    cached_net, cached_hash = _last_genesis_cache
    if cached_hash is None or cached_net is not net:
        cached_hash = bytes(reversed(bytes.fromhex(net.GENESIS)))
        _last_genesis_cache = (net, cached_hash)
    return cached_hash

# Below stuff is used in the test server

class ClientHandlerThread(threading.Thread, PrintError):
    """A per-connection thread for running a series of queued jobs.
    (this should be slaved to a controller)

    In case of ValidationError during a job, this will call `send_error` before
    closing the connection. You can implement this in subclasses.
    """
    noisy = True
    tls_handshake_timeout = 5.0
    class Disconnect(Exception):
        pass

    def __init__(self, connection):
        super().__init__(name=f"Fusion {type(self).__name__}")
        self.connection = connection
        self.dead = False
        self.jobs = queue.Queue()
        self.peername = None
        self._ssl_context = None
        self._ip_key = None
        self._ip_exempt = None
        self._peer_ip = None

    def diagnostic_name(self):
        if self.peername is None and self.connection and self.connection.socket:
            try: self.peername = ':'.join(str(x) for x in self.connection.socket.getpeername())
            except: pass  # on some systems socket.getpeername() is not supported
        peername = self.peername or '???'
        return f'Client {peername}'

    def addjob(self, job, *args):
        try:
            self.jobs.put((job, args))
            return True
        except AttributeError:
            return False # if tried to put job after cleanup

    def _do_tls_handshake(self):
        tls_sock = self._ssl_context.wrap_socket(
            self.connection.socket, server_side=True, do_handshake_on_connect=False)
        self.connection.socket = tls_sock
        deadline = time.monotonic() + self.tls_handshake_timeout
        tls_sock.setblocking(False)
        try:
            with selectors.DefaultSelector() as sel:
                registered = None
                while True:
                    try:
                        tls_sock.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        ev = selectors.EVENT_READ
                    except ssl.SSLWantWriteError:
                        ev = selectors.EVENT_WRITE
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise socket.timeout('TLS handshake timed out')
                    if registered is None:
                        sel.register(tls_sock, ev)
                        registered = ev
                    elif registered != ev:
                        sel.modify(tls_sock, ev)
                        registered = ev
                    if not sel.select(rem):
                        raise socket.timeout('TLS handshake timed out')
        finally:
            try:
                tls_sock.settimeout(self.connection.timeout)
            except OSError:
                pass

    def run(self,):
        try:
            if self._ssl_context is not None:
                try:
                    self._do_tls_handshake()
                except (OSError, ValueError) as exc:
                    raise FusionError(f'TLS handshake failed: {type(exc).__name__}: {exc}') from exc
            while True:
                try:
                    job, args = self.jobs.get(timeout=60)
                except queue.Empty:
                    raise FusionError('timed out due to lack of work (BUG)')
                try:
                    job(self, *args)
                except ValidationError as e:
                    self.print_error(str(e))
                    self.send_error(str(e))
                    return
        except self.Disconnect:
            pass
        except FusionError as exc:
            if self.noisy:
                self.print_error('failed: {}'.format(exc))
        except Exception:
            self.print_error('failed with exception')
            traceback.print_exc(file=sys.stderr)
        finally:
            self.dead = True
            del self.jobs # gc
            self.connection.close()

    def send_error(self, errormsg):
        pass

    @staticmethod
    def _killjob(c, reason):
        if reason is not None:
            c.send_error(reason)
            raise FusionError(f'killed: {reason}')
        raise FusionError(f'killed')

    def kill(self, reason = None, immediate = False):
        """ Kill this connection. If no reason provided (or immediate=True, e.g. server shutdown),
        the connection is closed immediately; otherwise a job with 'send_error' will be run after
        the current job finishes and then the connection will be closed. """
        self.dead = True
        # clear any other jobs
        while True:
            try:
                self.jobs.get_nowait()
            except (AttributeError, queue.Empty):
                break

        if reason is None or immediate:
            self.connection.close()

        self.addjob(self._killjob, None if immediate else reason)

class GenericServer(threading.Thread, PrintError):
    client_default_timeout = 5
    noisy = True
    max_connections = None  # optional concurrent live-client cap (None = unlimited, alpha13 default)
    max_connections_per_ip = None  # optional per-canonical-IP concurrent cap (None = unlimited)
    max_total_connections = None  # optional shared class-level cap across concurrent instances
    _shared_clients_lock = threading.Lock()
    _shared_clients = None  # optional WeakSet overridden by subclasses setting max_total_connections
    _shared_reserved = {}  # id(_shared_clients) -> in-flight reservation count under _shared_clients_lock
    exempt_loopback_connections = True  # loopback peers exempt from per-IP cap (local multi-wallet testing)

    def diagnostic_name(self):
        return f'{type(self).__name__}({self.host}:{self.port})'

    def __init__(self, bindhost, port, clientclass, upnp = None, ssl_context = None):
        """ If `port` is 0, then an ephemeral OS-selected port will be assigned.

        `bindhost` may be '0.0.0.0' in which case external connections will be
        accepted. (use at your own risk of DoS attacks!)

        if `upnp` is provided it should be a miniupnpc.UPnP object which has
        already been initialized with .discover() and .selectigd().

        `clientclass` should be a subclass of `ClientHandlerThread`."""
        super().__init__()
        self.daemon = True
        self.clientclass = clientclass
        self.bindhost = bindhost
        self.upnp = upnp
        self.ssl_context = ssl_context
        self.stopping = False
        self._listener_cleaned = False
        self.lock = threading.RLock()
        self.spawned_clients = WeakSet()
        self.listensock = None
        self._upnp_mapped_port = None

        family = socket.AF_INET6 if ':' in bindhost else socket.AF_INET
        listensock = None
        try:
            listensock = socket.socket(family, socket.SOCK_STREAM, 0)
            listensock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listensock.bind((bindhost, port))
            listensock.listen(20)
            listensock.settimeout(1)
            self.listensock = listensock

            self.local_port = listensock.getsockname()[1]

            if upnp is not None:
                eport = self.local_port
                # find a free port for the redirection
                r = upnp.getspecificportmapping(eport, 'TCP')
                while r is not None and eport < 65535:
                    eport = eport + 1
                    r = upnp.getspecificportmapping(eport, 'TCP')
                if r is not None:
                    raise OSError('no free UPnP port available')

                if not upnp.addportmapping(eport, 'TCP', upnp.lanaddr, self.local_port,
                                           'CashFusion', ''):
                    raise OSError(f'UPnP addportmapping failed for port {eport}')
                self._upnp_mapped_port = eport

                self.local_host = upnp.lanaddr
                self.host = upnp.externalipaddress()
                self.port = eport
            else:
                if bindhost == '0.0.0.0':
                    # discover local IP by making a 'connection' to internet.
                    # (no packets sent, it's UDP)
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.connect(('8.8.8.8', 1))
                        host = s.getsockname()[0]
                    except:
                        host = '127.0.0.1'
                    finally:
                        s.close()
                else:
                    host = bindhost
                self.host = self.local_host = host
                self.port = self.local_port
        except Exception:
            if listensock is not None and self.listensock is None:
                try:
                    listensock.close()
                except Exception:
                    pass
            self._cleanup_listener()
            raise

        self.name = self.diagnostic_name()

    def _cleanup_listener(self):
        with self.lock:
            if self._listener_cleaned:
                return
            self._listener_cleaned = True
            sock = self.listensock
            upnp_port = self._upnp_mapped_port
            self._upnp_mapped_port = None
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        if self.upnp is not None and upnp_port is not None:
            try:
                self.upnp.deleteportmapping(upnp_port, 'TCP')
            except Exception:
                pass

    def _on_stopping_locked(self):
        """Subclass hook invoked under `self.lock` once `self.stopping` is True, before killing clients."""
        pass

    def stop(self, reason = None):
        with self.lock:
            self.stopping = True
            self._on_stopping_locked()
            clients = list(self.spawned_clients)
            never_started = not self.is_alive()
        for c in clients:
            try:
                c.kill(reason = reason, immediate = True)
            except TypeError:
                c.kill(reason = reason)
        if never_started:
            self._cleanup_listener()

    def run(self,):
        self.print_error("started")
        try:
            while True:
                if self.stopping:
                    break
                try:
                    sock, src = self.listensock.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if self.stopping:
                        break
                    if exc.errno in (errno.EINTR, errno.ECONNABORTED, errno.EAGAIN, errno.EWOULDBLOCK):
                        continue
                    if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                        self.print_error(f'transient accept error: {exc}')
                        time.sleep(0.1)
                        continue
                    raise
                with self.lock:
                    if self.stopping:
                        sock.close()
                        break
                    peer_ip = src[0]
                    ip_key = None
                    ip_exempt = None
                    if self.max_connections_per_ip is not None:
                        try:
                            ip_key = address_key(peer_ip)
                            ip_exempt = self.exempt_loopback_connections and is_loopback_ip(peer_ip)
                        except ValueError:
                            ip_key = peer_ip
                            ip_exempt = False
                        if (not ip_exempt
                                and sum(1 for c in self.spawned_clients
                                        if not c.dead and getattr(c, '_ip_key', None) == ip_key)
                                >= self.max_connections_per_ip):
                            sock.close()
                            continue
                    if (self.max_connections is not None
                            and len(self.spawned_clients) >= self.max_connections
                            and sum(1 for c in self.spawned_clients if not c.dead) >= self.max_connections):
                        sock.close()
                        continue
                    reserved_shared = False
                    shared_key = None
                    if self.max_total_connections is not None and self._shared_clients is not None:
                        shared_key = id(self._shared_clients)
                        with self._shared_clients_lock:
                            in_flight = self._shared_reserved.get(shared_key, 0)
                            if (len(self._shared_clients) + in_flight >= self.max_total_connections
                                    and sum(1 for c in self._shared_clients if not c.dead) + in_flight
                                    >= self.max_total_connections):
                                sock.close()
                                continue
                            self._shared_reserved[shared_key] = in_flight + 1
                            reserved_shared = True
                    if self.noisy:
                        srcstr = ':'.join(str(x) for x in src)
                        self.print_error(f'new client: {srcstr}')
                        del srcstr
                    client = None
                    try:
                        connection = Connection(sock, self.client_default_timeout)
                        client = self.clientclass(connection)
                        client._ssl_context = self.ssl_context
                        client._ip_key = ip_key
                        client._ip_exempt = ip_exempt
                        client._peer_ip = peer_ip
                        client.noisy = self.noisy
                        self.spawned_clients.add(client)
                        if reserved_shared:
                            with self._shared_clients_lock:
                                self._shared_clients.add(client)
                                rem = self._shared_reserved.get(shared_key, 1) - 1
                                if rem > 0:
                                    self._shared_reserved[shared_key] = rem
                                else:
                                    self._shared_reserved.pop(shared_key, None)
                                reserved_shared = False
                        client.addjob(self.new_client_job)
                        client.start()
                    except Exception as exc:
                        self.print_error(f'failed to start client thread: {type(exc).__name__}: {exc}')
                        if reserved_shared:
                            with self._shared_clients_lock:
                                rem = self._shared_reserved.get(shared_key, 1) - 1
                                if rem > 0:
                                    self._shared_reserved[shared_key] = rem
                                else:
                                    self._shared_reserved.pop(shared_key, None)
                        if client is not None:
                            client.dead = True
                            self.spawned_clients.discard(client)
                            if self.max_total_connections is not None and self._shared_clients is not None:
                                with self._shared_clients_lock:
                                    self._shared_clients.discard(client)
                        try:
                            sock.close()
                        except OSError:
                            pass
                        continue
        except:
            self.print_error('failed with exception')
            traceback.print_exc(file=sys.stderr)
        finally:
            with self.lock:
                self.stopping = True
                self._on_stopping_locked()
                clients = list(self.spawned_clients)
            for c in clients:
                try:
                    c.kill(reason = 'server stopped', immediate = True)
                except TypeError:
                    c.kill(reason = 'server stopped')
            self._cleanup_listener()
            join_deadline = time.monotonic() + 1.0
            cur_thread = threading.current_thread()
            for c in clients:
                if c is not cur_thread and getattr(c, 'is_alive', lambda: False)():
                    rem = join_deadline - time.monotonic()
                    if rem <= 0:
                        break
                    c.join(timeout = rem)
        self.print_error("stopped")

    def new_client_job(self, client):
        raise FusionError("client handler not implemented")
