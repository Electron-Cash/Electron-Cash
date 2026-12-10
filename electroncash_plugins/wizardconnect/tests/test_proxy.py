import contextlib
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
from unittest.mock import Mock, patch

import socks

from electroncash_plugins.wizardconnect.proxy import configured_proxy
from electroncash_plugins.wizardconnect.relay import NostrRelayThread
from electroncash.network import Network

from .test_relay import _handshake_response


@contextmanager
def server(*handlers):
    # Consume one real loopback connection per handler and propagate fixture errors.
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(2)

        def serve():
            for handler in handlers:
                connection, _ = listener.accept()
                with connection, connection.makefile("rb") as stream:
                    connection.settimeout(2)
                    handler(connection, stream)

        with ThreadPoolExecutor(max_workers=1) as executor:
            job = executor.submit(serve)
            yield listener.getsockname()[1]
            job.result(timeout=3)


@contextmanager
def electron_cash_proxy(proxy):
    # Use EC's real global monkeypatches, but leave no changes for other tests.
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(socket, "_socketobject", socket.socket, create=True))
        stack.enter_context(patch.object(socket, "_getaddrinfo", socket.getaddrinfo, create=True))
        stack.enter_context(patch.object(socks.socksocket, "default_proxy", None))
        network = Mock()
        Network.set_proxy(network, proxy)
        try:
            yield
        finally:
            Network.set_proxy(network, None)


def headers(stream):
    while line := stream.readline():
        if line == b"\r\n":
            return
        yield line


def websocket(connection, stream):
    connection.sendall(_handshake_response(b"".join(headers(stream))))
    stream.read(2)  # The client subscribes after a successful upgrade.


class TestProxyRouting(unittest.TestCase):
    def test_relay_retry_reads_settings_and_sends_hostname_to_socks5(self):
        config = {}
        statuses = []

        def on_status(status):
            statuses.append(status)
            relay.stop()

        relay = NostrRelayThread(
            "ws://relay.invalid:8443",
            b"",
            "",
            "",
            None,
            on_status,
            get_proxy=partial(configured_proxy, config),
        )

        def socks5(connection, stream):
            self.assertEqual(stream.read(3), b"\x05\x01\x00")
            connection.sendall(b"\x05\x00")
            self.assertEqual(stream.read(5), b"\x05\x01\x00\x03\x0d")
            self.assertEqual(stream.read(15), b"relay.invalid\x20\xfb")
            connection.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            websocket(connection, stream)

        with contextlib.ExitStack() as stack:
            port = stack.enter_context(server(socks5))
            direct = stack.enter_context(patch("electroncash_plugins.wizardconnect.relay.connect_direct", side_effect=OSError))
            stack.enter_context(patch.object(
                socket, "getaddrinfo", side_effect=AssertionError("local DNS")
            ))
            stack.enter_context(patch.object(
                socket, "gethostbyname", side_effect=AssertionError("local DNS")
            ))
            with self.assertRaises(OSError):
                relay._connect_and_run()
            direct.assert_called_once_with(("relay.invalid", 8443), timeout=10)
            config["proxy"] = f"socks5:127.0.0.1:{port}"
            try:
                relay._connect_and_run()
            finally:
                relay._close_socket()
            self.assertEqual(statuses, ["connected"])
            self.assertEqual(direct.call_count, 1)

    def test_relay_does_not_connect_directly_when_socks4_refuses(self):
        def refuse(connection, stream):
            self.assertEqual(stream.read(8), b"\x04\x01\x01\xbb\x00\x00\x00\x01")
            self.assertEqual(stream.read(15), b"\0relay.invalid\0")
            connection.sendall(b"\x00\x5b\x00\x00\x00\x00\x00\x00")

        with contextlib.ExitStack() as stack:
            port = stack.enter_context(server(refuse))
            stack.enter_context(patch(
                "electroncash_plugins.wizardconnect.relay.connect_direct",
                side_effect=AssertionError("direct"),
            ))
            stack.enter_context(patch.object(
                socket, "gethostbyname", side_effect=AssertionError("local DNS")
            ))
            config = {"proxy": f"socks4:127.0.0.1:{port}"}
            relay = NostrRelayThread(
                "wss://relay.invalid",
                b"",
                "",
                "",
                None,
                None,
                get_proxy=partial(configured_proxy, config),
            )
            with self.assertRaises(OSError):
                relay._connect_and_run()
