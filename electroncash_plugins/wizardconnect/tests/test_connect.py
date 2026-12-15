import contextlib
import unittest
from socket import AF_INET, AF_INET6, SOCK_STREAM
from unittest.mock import MagicMock, Mock, patch

from electroncash_plugins.wizardconnect.proxy import connect_direct


class TestConnectDirect(unittest.TestCase):
    def test_resolved_addresses_share_connect_deadline(self):
        addresses = [
            (AF_INET, SOCK_STREAM, 0, "", (f"192.0.2.{i}", 443)) for i in range(1, 4)
        ]
        attempts = [Mock(), Mock()]
        for attempt in attempts:
            attempt.connect.side_effect = TimeoutError
        with contextlib.ExitStack() as stack:
            dns = stack.enter_context(patch(
                "electroncash_plugins.wizardconnect.proxy.socket._getaddrinfo",
                return_value=addresses,
                create=True,
            ))
            sockets = stack.enter_context(patch(
                "electroncash_plugins.wizardconnect.proxy.socket._socketobject",
                side_effect=attempts,
                create=True,
            ))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.proxy.monotonic", side_effect=[0, 0, 7, 10]))
            with self.assertRaisesRegex(TimeoutError, "deadline expired"):
                connect_direct(("example.com", 443), 10)
        dns.assert_called_once()
        self.assertEqual(sockets.call_count, 2)
        for attempt, budget in zip(attempts, (10, 3)):
            attempt.settimeout.assert_called_once_with(budget)
            attempt.close.assert_called_once()

    def test_direct_connection_uses_ipv4_if_ipv6_socket_is_unavailable(self):
        addresses = [
            (AF_INET6, SOCK_STREAM, 0, "", ("2001:db8::1", 443, 0, 0)),
            (AF_INET, SOCK_STREAM, 0, "", ("192.0.2.1", 443)),
        ]
        ipv4 = MagicMock()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch(
                "electroncash_plugins.wizardconnect.proxy.socket._getaddrinfo",
                return_value=addresses,
                create=True,
            ))
            stack.enter_context(patch(
                "electroncash_plugins.wizardconnect.proxy.socket._socketobject",
                side_effect=[OSError("Address family not supported"), ipv4],
                create=True,
            ))
            with connect_direct(("example.com", 443), 10):
                ipv4.connect.assert_called_once_with(("192.0.2.1", 443))

