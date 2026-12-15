import contextlib
import socket
import ssl
import unittest
from functools import partial
from unittest.mock import patch

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from electroncash_plugins.wizardconnect.dapp_icons import _fetch_icon
from electroncash_plugins.wizardconnect.proxy import configured_proxy

from .test_proxy import electron_cash_proxy, headers, server


class TestIconProxy(unittest.TestCase):
    def test_icon_redirect_is_tunnelled_and_proxy_refusal_skips_icon(self):
        def reply(host, path, response, *, tunnel=True):
            def handle(connection, stream):
                self.assertIn(
                    stream.readline(),
                    (
                        f"CONNECT {host}:443 HTTP/1.0\r\n".encode(),
                        f"CONNECT {host}:443 HTTP/1.1\r\n".encode(),
                    ),
                )
                request_headers = dict(
                    line.strip().split(b": ", 1) for line in headers(stream)
                )
                scheme, token = request_headers[b"Proxy-Authorization"].split()
                self.assertEqual((scheme.lower(), token), (b"basic", b"dXNlcjpwYXNz"))
                if not tunnel:
                    connection.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                connection.sendall(b"HTTP/1.1 200 Connection Established\r\n")
                # The next request must wait for the end of the CONNECT headers.
                connection.settimeout(0.05)
                with self.assertRaises(socket.timeout):
                    connection.recv(1)
                connection.settimeout(2)
                connection.sendall(b"X-Proxy: fixture\r\n\r\n")
                self.assertEqual(stream.readline(), f"GET {path} HTTP/1.1\r\n".encode())
                list(headers(stream))
                connection.sendall(response)

            return handle

        redirect = b"HTTP/1.1 302 Found\r\nLocation: https://final.invalid/icon\r\n\r\n"
        ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nicon"
        for refuse in (False, True):
            with contextlib.ExitStack() as stack:
                stack.enter_context(self.subTest(refuse=refuse))
                port = stack.enter_context(server(
                    reply("first.invalid", "/", redirect),
                    reply("final.invalid", "/icon", ok, tunnel=not refuse),
                ))
                # Exercise urllib and both loopback tunnels without a test CA.
                stack.enter_context(patch.object(
                    ssl.SSLContext, "wrap_socket", side_effect=lambda sock, **_: sock
                ))
                stack.enter_context(electron_cash_proxy(
                    configured_proxy({"proxy": f"http:127.0.0.1:{port}:user:pass"})
                ))
                stack.enter_context(patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")))
                stack.enter_context(patch.object(socket, "_getaddrinfo", side_effect=AssertionError("DNS")))
                stack.enter_context(patch.object(
                    socket, "create_connection", side_effect=AssertionError("direct")
                ))
                config = {"proxy": f"http:127.0.0.1:{port}:user:pass"}
                self.assertEqual(
                    _fetch_icon(
                        "https://first.invalid/", partial(configured_proxy, config)
                    ),
                    None if refuse else b"icon",
                )

    def test_unconfigured_icon_downloads_directly_before_ec_applies_change(self):
        def reply(connection, stream):
            self.assertEqual(stream.readline(), b"GET /icon HTTP/1.1\r\n")
            list(headers(stream))
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nicon")

        with contextlib.ExitStack() as stack:
            port = stack.enter_context(server(reply))
            stack.enter_context(patch.object(
                ssl.SSLContext, "wrap_socket", side_effect=lambda sock, **_: sock
            ))
            stack.enter_context(electron_cash_proxy(configured_proxy({"proxy": "socks5:127.0.0.1:1"})))
            self.assertEqual(
                _fetch_icon(
                    f"https://127.0.0.1:{port}/icon", partial(configured_proxy, {})
                ),
                b"icon",
            )

    def test_invalid_proxy_configuration_never_resolves_icon_host(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("local DNS")):
            config = {"proxy": "socks5:127.0.0.1:not-a-port"}
            self.assertIsNone(
                _fetch_icon("https://icon.invalid/", partial(configured_proxy, config))
            )

    def test_expired_icon_budget_interrupts_proxy_negotiation(self):
        def stall(connection, stream):
            self.assertTrue(stream.readline().startswith(b"CONNECT icon.invalid:443 "))
            list(headers(stream))
            # The client closes without waiting out a fresh per-read timeout.
            self.assertEqual(stream.read(1), b"")

        with contextlib.ExitStack() as stack:
            port = stack.enter_context(server(stall))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.proxy.monotonic", side_effect=[0, 0, 11]))
            config = {"proxy": f"http:127.0.0.1:{port}"}
            self.assertIsNone(
                _fetch_icon("https://icon.invalid/", partial(configured_proxy, config))
            )
