"""Open per-connection tunnels using Electron Cash's proxy settings."""

from base64 import b64encode
from http.client import HTTPConnection, HTTPException
import re
import socket
from time import monotonic

import socks
from electroncash.network import deserialize_proxy

_SOCKS_MODES = {"socks4": socks.SOCKS4, "socks5": socks.SOCKS5}


def configured_proxy(config):
    value = config.get("proxy")
    if value is None or (isinstance(value, str) and value.lower() == "none"):
        return None
    proxy = deserialize_proxy(value)
    if not proxy or not proxy["host"] or not 0 < int(proxy["port"]) <= 65535:
        raise OSError("Invalid Electron Cash proxy settings")
    return proxy


def _remaining(deadline):
    timeout = deadline - monotonic()
    if timeout <= 0:
        raise TimeoutError("Connection deadline expired")
    return timeout


def connect_direct(address, timeout, source_address=None):
    deadline = monotonic() + timeout
    # EC may still have a different active route than the configuration
    # snapshot. Don't depend on its process-wide socket or DNS wrappers.
    resolve = getattr(socket, "_getaddrinfo", socket.getaddrinfo)
    make_socket = getattr(socket, "_socketobject", None) or socket.socket
    addresses = resolve(*address, type=socket.SOCK_STREAM)
    error = OSError("No addresses found for host")
    for family, kind, protocol, _, target in addresses:
        budget = _remaining(deadline)
        sock = None
        try:
            sock = make_socket(family, kind, protocol)
            sock.settimeout(budget)
            if source_address:
                sock.bind(source_address)
            sock.connect(target)
        except OSError as exc:
            if sock is not None:
                sock.close()
            error = exc
        else:
            return sock
    raise error


class _ProxySocket(socks.socksocket):
    _negotiation_deadline = None

    def recv_into(self, *args, **kwargs):
        if self._negotiation_deadline is not None:
            # PySocks and http.client both read negotiation replies using
            # socket.makefile(). A per-read timeout alone permits trickling.
            self.settimeout(_remaining(self._negotiation_deadline))
        return super().recv_into(*args, **kwargs)


def _http_tunnel(sock, proxy, host, port):
    endpoint = proxy["host"], int(proxy["port"])
    headers = {}
    if proxy.get("user") and proxy.get("password"):
        auth = f'{proxy["user"]}:{proxy["password"]}'.encode()
        headers["Proxy-Authorization"] = "Basic " + b64encode(auth).decode("ascii")
    connection = HTTPConnection(*endpoint)
    connection.set_tunnel(host, port, headers)

    # Bypass EC's process-wide socket patch only to reach the proxy itself.
    sock.set_proxy(None)
    sock.connect(endpoint)
    connection.sock = sock
    # Unlike PySocks' HTTP negotiator, consume all CONNECT response headers
    # before handing the socket to TLS, even when the headers arrive separately.
    connection._tunnel()


def connect_via_proxy(address, timeout, proxy):
    host, port = address
    # Pass a DNS name (including IDNs and onion names) or an IPv4 address,
    # not arbitrary bytes that could alter the proxy request.
    host = host.encode("idna").decode("ascii")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", host) or not 0 < port <= 65535:
        raise OSError("Unsupported proxy destination")

    deadline = monotonic() + timeout
    sock = _ProxySocket()
    sock._negotiation_deadline = deadline
    try:
        sock.settimeout(_remaining(deadline))
        if proxy["mode"] == "http":
            _http_tunnel(sock, proxy, host, port)
        else:
            sock.set_proxy(
                _SOCKS_MODES[proxy["mode"]],
                proxy["host"],
                int(proxy["port"]),
                rdns=True,
                username=proxy.get("user") or None,
                password=proxy.get("password") or None,
            )
            sock.connect((host, port))
        sock.settimeout(_remaining(deadline))
    except (OSError, ValueError, HTTPException, KeyError):
        sock.close()
        raise
    sock._negotiation_deadline = None
    return sock
