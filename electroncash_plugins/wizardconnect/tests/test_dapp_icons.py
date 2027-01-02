import contextlib
import unittest
from email.message import Message
from socket import AF_INET, AF_INET6, SOCK_STREAM, create_server
from ssl import SSLContext
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
from urllib.request import HTTPSHandler

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from electroncash_plugins.wizardconnect.dapp_icons import IconFetcher, _fetch_icon
from electroncash_plugins.wizardconnect.proxy import connect_direct

_URL = "https://example.com/icon.png"


def _response(status=200, **headers):
    message = Message()
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    response = Mock(status=status, code=status, headers=message, msg="")
    response.info.return_value = message
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    return response


class TestIconFetch(unittest.TestCase):
    def test_running_icon_downloads_are_bounded_across_tabs(self):
        pending = []

        def spawn(*, target, args, daemon):
            return SimpleNamespace(start=lambda: pending.append((target, args)))

        first = IconFetcher(lambda: None)
        second = IconFetcher(lambda: None)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons.Thread", side_effect=spawn))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons._fetch_icon", return_value=None))
            try:
                for i in range(4):
                    self.assertTrue(first.fetch(str(i), _URL))
                self.assertFalse(second.fetch("other", _URL))
                target, args = pending.pop(0)
                target(*args)
                self.assertTrue(second.fetch("other", _URL))
            finally:
                for target, args in pending:
                    target(*args)

    def test_rejects_non_https_and_credentialed_redirect_targets(self):
        for target in (
            "http://example.com/icon.png",
            "https://user@example.com/icon.png",
        ):
            with self.subTest(target=target):
                response = _response(302, Location=target)
                with patch.object(
                    HTTPSHandler, "do_open", return_value=response
                ) as get:
                    self.assertIsNone(_fetch_icon(_URL))
                get.assert_called_once()
                response.read1.assert_not_called()

    def test_rejects_initial_userinfo_without_opening_connection(self):
        with patch.object(HTTPSHandler, "do_open") as get:
            self.assertIsNone(_fetch_icon("https://user:password@example.com/icon.png"))
        get.assert_not_called()

    def test_redirect_loop_stops_after_three_hops(self):
        response = _response(302, Location="/other.png")
        with patch.object(HTTPSHandler, "do_open", return_value=response) as get:
            self.assertIsNone(_fetch_icon(_URL))
        self.assertEqual(get.call_count, 4)
        response.read1.assert_not_called()

    def test_rejects_compressed_response(self):
        response = _response(Content_Encoding="gzip")
        with patch.object(HTTPSHandler, "do_open", return_value=response) as get:
            self.assertIsNone(_fetch_icon(_URL))
        self.assertEqual(
            get.call_args.args[1].get_header("Accept-encoding"), "identity"
        )
        response.read1.assert_not_called()

    def test_rejects_stream_that_exceeds_byte_limit(self):
        response = _response()
        response.read1.side_effect = lambda size: b"x" * size
        with patch.object(HTTPSHandler, "do_open", return_value=response):
            self.assertIsNone(_fetch_icon(_URL))
        self.assertEqual(
            sum(call.args[0] for call in response.read1.call_args_list), 262_145
        )

    def test_redirect_and_body_share_total_deadline(self):
        redirect = _response(302, Location="/other.png")
        response = _response()
        clock = Mock(side_effect=[0, 0, 3, 3, 6, 6, 10])
        response.read1.return_value = b"chunk"
        with contextlib.ExitStack() as stack:
            get = stack.enter_context(patch.object(
                HTTPSHandler, "do_open", side_effect=[redirect, response]
            ))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons.monotonic", clock))
            self.assertIsNone(_fetch_icon(_URL))
        self.assertEqual([call.args[1].timeout for call in get.call_args_list], [10, 7])
        response.read1.assert_called_once()

    def test_deadline_interrupts_trickled_headers(self):
        stop = Event()
        sent_headers = Event()
        with create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(2)
            port = listener.getsockname()[1]

            def serve():
                connection, _ = listener.accept()
                with connection:
                    connection.recv(4096)
                    connection.sendall(b"HTTP/1.1 200 OK\r\n")
                    sent_headers.set()
                    while not stop.wait(0.025):
                        try:
                            connection.sendall(b"X-Test: slow\r\n")
                        except OSError:
                            break

            server = Thread(target=serve, daemon=True)
            server.start()
            try:
                # Exercise the real socket and header parser without a test CA.
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(
                        SSLContext, "wrap_socket", side_effect=lambda sock, **_: sock
                    ))
                    stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons._FETCH_TIMEOUT", 0.25))
                    start = monotonic()
                    self.assertIsNone(_fetch_icon(f"https://127.0.0.1:{port}/icon"))
                    elapsed = monotonic() - start
            finally:
                stop.set()
                server.join(2)
        self.assertTrue(sent_headers.is_set())
        self.assertLess(elapsed, 0.8)
