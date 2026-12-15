# Tests for the tab's disconnect wiring. No widgets are created.

import os
import shutil
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import DEFAULT, Mock, patch

from ._compat import EnterContextMixin

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from electroncash.keystore import from_seed
from electroncash.storage import WalletStorage

from electroncash_plugins.wizardconnect.bech32 import bech32_padded_encode
from electroncash_plugins.wizardconnect.protocol import (
    WizardConnectSession,
    build_sign_response,
    get_wallet_xpubs,
)
from electroncash_plugins.wizardconnect.qt import WizardConnectTab
from electroncash_plugins.wizardconnect.session_storage import STORAGE_KEY, restore_sessions

from .test_message_signing import SEED

class _RecordingRelay:
    """Stand-in relay thread that records what the session queues."""

    def __init__(self):
        self.events = []  # ("send", msg) / ("stop", None)

    def send_message(self, msg):
        self.events.append(("send", msg))

    def stop(self):
        self.events.append(("stop", None))

    def is_alive(self):
        return False

def _make_session(relay, uri=None, **kwargs):
    if uri is None:
        pubkey = bech32_padded_encode(bytes(range(32)))
        secret = bech32_padded_encode(bytes(range(8)))
        uri = f"wiz://?p={pubkey}&s={secret}"
    session = WizardConnectSession(
        uri=uri,
        wallet=None,
        on_message=lambda sess, msg: None,
        on_status=lambda sess, st: None,
        on_sign_request=lambda sess, req: None,
        on_sign_cancel=lambda sess, seq: None,
        on_disconnect=lambda sess: None,
        **kwargs,
    )
    session.relay_threads = [relay]
    return session

class _FakeDialog:
    def __init__(self):
        self.rejected = False

    def reject(self):
        self.rejected = True

class _FakeCard:
    def update_session(self, _session):
        pass

    def deleteLater(self):
        pass

class _FakeLabel:
    def setText(self, _text):  # pylint: disable=invalid-name
        pass

class _FakeTab:
    """Borrows the real tab methods; only the collaborators are stubbed."""

    _on_disconnect = WizardConnectTab._on_disconnect
    _on_remote_disconnect = WizardConnectTab._on_remote_disconnect
    _finish_disconnect = WizardConnectTab._finish_disconnect
    _close_sign_dialogs = WizardConnectTab._close_sign_dialogs
    _show_storage_error = WizardConnectTab._show_storage_error
    close_all = WizardConnectTab.close_all
    _close_scan_dialog = WizardConnectTab._close_scan_dialog
    _on_sign_request = WizardConnectTab._on_sign_request

    def __init__(self, connection_id, session, dialog=None):
        self._closed = False
        self.sessions = {connection_id: session}
        self._cards = {connection_id: _FakeCard()}
        self._open_dialogs = {}
        self._scan_dialog = None
        self._dapp_icons = {}
        if dialog is not None:
            self._open_dialogs[(connection_id, 1)] = dialog
        self.status_label = _FakeLabel()
        self._save_outcomes_timer = Mock()
        self.window = SimpleNamespace(show_error=Mock())
        self.print_error = Mock()

    def _save_uris(self, forget_uri=None, report_failure=False):
        return True

    def _update_visibility(self):
        pass

class TestLocalDisconnect(unittest.TestCase):
    def test_queues_rejection_before_disconnect(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        session._on_relay_message(
            session.dapp_pubkey_hex,
            {"action": "sign_transaction_request", "time": 2000, "sequence": 1},
        )
        dialog = _FakeDialog()
        tab = _FakeTab("wc_1", session, dialog)

        tab._on_disconnect("wc_1")

        self.assertEqual([kind for kind, _ in relay.events], ["send", "send", "stop"])
        reply = relay.events[0][1]
        self.assertEqual(reply["action"], "sign_transaction_response")
        self.assertEqual(reply["sequence"], 1)
        self.assertEqual(reply["error"], "User rejected")
        self.assertEqual(relay.events[1][1]["action"], "disconnect")
        self.assertTrue(dialog.rejected)
        self.assertEqual(tab.sessions, {})
        self.assertEqual(session.state, session.DISCONNECTED)

class TestRemoteDisconnect(EnterContextMixin, unittest.TestCase):
    def test_sends_nothing_to_dapp(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        session._on_relay_message(
            session.dapp_pubkey_hex,
            {"action": "sign_transaction_request", "time": 2000, "sequence": 1},
        )
        dialog = _FakeDialog()
        tab = _FakeTab("wc_1", session, dialog)

        session._on_relay_message(
            session.dapp_pubkey_hex, {"action": "disconnect", "time": 2200}
        )
        tab._on_remote_disconnect("wc_1")

        self.assertEqual(relay.events, [("stop", None)])
        self.assertTrue(dialog.rejected)
        self.assertEqual(tab.sessions, {})

    def test_no_prompt_for_request_delivered_after_disconnect(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        tab = _FakeTab("wc_1", session)
        tab._pending_sign_requests = {}

        session._on_relay_message(
            session.dapp_pubkey_hex, {"action": "disconnect", "time": 2200}
        )
        # The queued request is delivered before the queued removal.
        tab._on_sign_request(
            "wc_1", {"action": "sign_transaction_request", "time": 2000, "sequence": 1}
        )

        self.assertEqual(tab._pending_sign_requests, {})
        self.assertEqual(relay.events, [("stop", None)])

    def test_removal_save_failure_is_visible(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        tab = _FakeTab(session.connection_id, session)
        path = str(Path(self.enterContext(TemporaryDirectory())) / "wallet")
        storage = WalletStorage(path)
        tab.wallet = SimpleNamespace(storage=storage)
        tab._save_uris = WizardConnectTab._save_uris.__get__(tab)
        tab._save_uris()

        session._process_message({"action": "disconnect"})
        with patch.object(storage, "write", side_effect=OSError("disk full")):
            tab._on_remote_disconnect(session.connection_id)

        self.assertTrue(session.retired)
        self.assertIn(session.connection_id, tab.sessions)
        self.assertIn("could not forget", tab.window.show_error.call_args.args[0])
        self.assertIn("disk full", tab.window.show_error.call_args.args[0])
        tab._on_disconnect(session.connection_id)
        self.assertEqual(tab.sessions, {})
        self.assertEqual(WalletStorage(path).get(STORAGE_KEY), [])

    def test_remote_removal_during_local_save_error_does_not_update_removed_card(self):
        session = _make_session(_RecordingRelay())
        connection = session.connection_id
        tab = _FakeTab(connection, session)
        card = tab._cards[connection]
        card.update_session = Mock()
        path = str(Path(self.enterContext(TemporaryDirectory())) / "wallet")
        storage = WalletStorage(path)
        tab.wallet = SimpleNamespace(storage=storage)
        tab._save_uris = WizardConnectTab._save_uris.__get__(tab)
        tab._save_uris()
        tab.window.show_error.side_effect = lambda _: tab._on_remote_disconnect(
            connection
        )
        with patch.object(
            storage,
            "write",
            wraps=storage.write,
            side_effect=[OSError("disk full"), DEFAULT],
        ):
            tab._on_disconnect(connection)
        card.update_session.assert_not_called()
        self.assertEqual(WalletStorage(path).get(STORAGE_KEY), [])

    def test_window_close_before_queued_disconnect_does_not_restore_pairing(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        tab = _FakeTab(session.connection_id, session)
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "wallet")
            tab.wallet = SimpleNamespace(storage=WalletStorage(path))
            tab._save_uris = WizardConnectTab._save_uris.__get__(tab)
            tab._save_uris()
            self.assertEqual(len(WalletStorage(path).get(STORAGE_KEY)), 1)

            session._process_message({"action": "disconnect"})
            tab.close_all()
            tab._on_remote_disconnect(session.connection_id)

            self.assertEqual(WalletStorage(path).get(STORAGE_KEY), [])

class TestCloseAll(unittest.TestCase):
    def test_stops_sessions_without_messages(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        tab = _FakeTab("wc_1", session)

        tab.close_all()

        self.assertEqual(relay.events, [("stop", None)])
        self.assertEqual(session.state, session.DISCONNECTED)

class TestPersistedSessions(EnterContextMixin, unittest.TestCase):
    def test_save_and_restore_only_terminal_sequences_per_uri(self):
        relay = _RecordingRelay()
        session = _make_session(relay)
        request = {"action": "sign_transaction_request", "sequence": 1}
        session._process_message(request)
        session.send_sign_reply(1, build_sign_response(1, "deadbeef"))
        session._process_message({"action": "sign_cancel", "sequence": 2})
        session._process_message(dict(request, sequence=3))
        tab = _FakeTab(session.connection_id, session)
        tab.print_error = Mock()
        path = str(Path(self.enterContext(TemporaryDirectory())) / "wallet")
        keystore = from_seed(SEED, "", seed_type="bip39")
        tab.wallet = SimpleNamespace(
            get_keystores=lambda: [keystore],
            storage=WalletStorage(path),
        )
        tab._save_uris = WizardConnectTab._save_uris.__get__(tab)
        tab.close_all()
        self.assertNotIn("deadbeef", Path(path).read_text())

        tab._connect_uri = lambda *args, **kwargs: WizardConnectTab._connect_uri(
            tab, *args, **kwargs
        )
        tab._add_connection_card = Mock()
        tab._get_proxy = lambda: None
        tab._relay_on_sign_request = Mock()
        tab._relay_on_sign_message_request = Mock()
        tab._relay_on_sign_outcomes_changed = Mock()
        tab._relay_on_message = Mock()
        tab._relay_on_status = Mock()
        tab._relay_on_sign_cancel = Mock()
        tab._relay_on_disconnect = Mock()
        tab._closed = False
        with patch.object(WizardConnectSession, "start"):
            WizardConnectTab._restore_sessions(tab)

        self.addCleanup(next(iter(tab.sessions.values())).shutdown_silently)
        restored = next(iter(tab.sessions.values()))
        self.assertEqual(restored.uri, session.uri)
        self.assertEqual(restored.our_pubkey, session.our_pubkey)
        for call in tab.print_error.call_args_list:
            self.assertNotIn("wiz://", call.args[0])
        relay.events.clear()
        restored.relay_threads = [relay]
        for sequence in (1, 2, 3):
            restored._process_message(dict(request, sequence=sequence))

        tab._relay_on_sign_request.assert_called_once_with(
            restored, dict(request, sequence=3)
        )
        self.assertEqual(len(relay.events), 1)
        kind, reply = relay.events[0]
        self.assertEqual(kind, "send")
        self.assertEqual(reply["sequence"], 1)
        self.assertEqual(reply["errorCode"], "already_answered")

    def test_outcome_save_keeps_a_legacy_pairing_deferred_by_write_failure(self):
        relay = _RecordingRelay()
        pinned = _make_session(relay)
        tab = _FakeTab(pinned.connection_id, pinned)
        tab.sessions.clear()
        key = pinned.our_privkey.hex()
        legacy = {"uri": pinned.uri.replace("wiz://", "wiz://example.com"), "key": key}
        keystore = from_seed(SEED, "", seed_type="bip39")
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "wallet")
            storage = WalletStorage(path)
            tab.wallet = SimpleNamespace(
                storage=storage, get_keystores=lambda: [keystore]
            )
            storage.put(
                STORAGE_KEY,
                [
                    {
                        "uri": pinned.uri,
                        "key": key,
                        "advertised_xpubs": get_wallet_xpubs(tab.wallet),
                    },
                    legacy,
                ],
            )
            storage.write()

            def outcome_changed(session):
                WizardConnectTab._on_sign_outcomes_changed(tab, session.connection_id)

            def connect(uri, **kwargs):
                session = _make_session(
                    relay,
                    uri,
                    on_sign_outcomes_changed=outcome_changed,
                    **kwargs,
                )
                tab.sessions[session.connection_id] = session
                return True

            tab._connect_uri = connect
            tab._save_uris = WizardConnectTab._save_uris.__get__(tab)
            tab._save_outcomes_timer.isActive.return_value = False
            tab._save_outcomes_timer.start.side_effect = tab._save_uris
            with patch.object(storage, "write", side_effect=OSError("disk full")):
                WizardConnectTab._restore_sessions(tab)
            (restored,) = tab.sessions.values()
            self.assertEqual(restored.uri, pinned.uri)

            restored._process_message({"action": "sign_cancel", "sequence": 7})
            saved = {e["uri"]: e for e in WalletStorage(path).get(STORAGE_KEY)}
            self.assertEqual(
                saved[pinned.uri]["sign_outcomes"][0][:2], [7, "cancelled"]
            )
            self.assertEqual(saved.get(legacy["uri"]), legacy)

            restored._process_message({"action": "disconnect"})
            tab._on_remote_disconnect(restored.connection_id)
            self.assertEqual(WalletStorage(path).get(STORAGE_KEY), [legacy])

class TestPairingStartup(EnterContextMixin, unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.directory / "wallet"
        self.keystore = from_seed(SEED, "", seed_type="bip39")
        self.tab = self.make_tab(self.path)
        self.uri = _make_session(_RecordingRelay()).uri
        self._session_start = WizardConnectSession.start
        self.start = self.enterContext(
            patch.object(WizardConnectSession, "start", autospec=True)
        )

    def make_tab(self, path, **storage_args):
        tab = SimpleNamespace(
            _closed=False,
            wallet=SimpleNamespace(
                storage=WalletStorage(str(path), **storage_args),
                get_keystores=lambda: [self.keystore],
            ),
            window=SimpleNamespace(question=Mock(return_value=True), show_error=Mock()),
            status_label=Mock(),
            sessions={},
            print_error=Mock(),
            _add_connection_card=Mock(),
            _get_proxy=Mock(),
            _relay_on_message=Mock(),
            _relay_on_status=Mock(),
            _relay_on_sign_request=Mock(),
            _relay_on_sign_message_request=Mock(),
            _relay_on_sign_cancel=Mock(),
            _relay_on_disconnect=Mock(),
            _relay_on_sign_outcomes_changed=Mock(),
        )
        for name in (
            "_connect_uri",
            "_confirm_pairing",
            "_restore_sessions",
            "_show_storage_error",
        ):
            setattr(tab, name, getattr(WizardConnectTab, name).__get__(tab))
        self.addCleanup(lambda: [s.shutdown_silently() for s in tab.sessions.values()])
        return tab

    def test_declining_pairing_neither_writes_nor_connects(self):
        self.tab.window.question.return_value = False
        self.assertFalse(self.tab._connect_uri(self.uri))
        (notice,) = self.tab.window.question.call_args.args
        self.assertIn("see your wallet’s balances and transactions", notice)
        self.assertIn("even after you disconnect", notice)
        self.assertIn("can’t spend your funds without your approval", notice)
        self.assertIn("saved in this wallet file", notice)
        self.assertIn("reconnect automatically", notice)
        self.assertNotIn(self.uri, notice)
        self.assertFalse(self.path.exists())
        self.start.assert_not_called()

    def test_pairing_is_on_disk_before_relay_can_announce(self):
        def start(session):
            (entry,) = WalletStorage(str(self.path)).get(STORAGE_KEY)
            self.assertEqual(entry["uri"], self.uri)
            self.assertEqual(entry["key"], session.our_privkey.hex())
            self.assertEqual(
                entry["advertised_xpubs"], get_wallet_xpubs(self.tab.wallet)
            )

        self.start.side_effect = start
        self.assertTrue(self.tab._connect_uri(self.uri))
        self.start.assert_called_once()

    def test_failed_write_does_not_leave_a_live_or_staged_pairing(self):
        storage = self.tab.wallet.storage
        with patch.object(storage, "write", side_effect=OSError("disk full")):
            self.assertFalse(self.tab._connect_uri(self.uri))
        self.start.assert_not_called()
        self.assertEqual(self.tab.sessions, {})
        storage.write()
        self.assertIsNone(WalletStorage(str(self.path)).get(STORAGE_KEY))
        self.tab.window.show_error.assert_called_once_with(
            "Could not save WizardConnect sessions: disk full"
        )

    def test_post_replace_write_error_does_not_create_a_restorable_pairing(self):
        self.tab.wallet.storage.write()
        chmod = os.chmod
        failed = False

        def fail_once(path, mode):
            nonlocal failed
            if not failed:
                failed = True
                raise PermissionError("could not set wallet permissions")
            chmod(path, mode)

        with patch.object(os, "chmod", side_effect=fail_once):
            self.assertFalse(self.tab._connect_uri(self.uri))

        self.assertIsNone(WalletStorage(str(self.path)).get(STORAGE_KEY))
        self.make_tab(self.path)._restore_sessions()
        self.start.assert_not_called()

    def test_in_memory_wallet_cannot_activate_a_durable_pairing(self):
        tab = self.make_tab(self.directory / "memory", in_memory_only=True)
        self.assertFalse(tab._connect_uri(self.uri))
        self.start.assert_not_called()
        self.assertIn("not written", tab.window.show_error.call_args.args[0])

    def test_same_pairing_in_copied_wallet_cannot_start_until_owner_closes(self):
        self.assertTrue(self.tab._connect_uri(self.uri))
        copy = self.directory / "copy"
        shutil.copyfile(self.path, copy)
        copied = self.make_tab(copy)
        copied._restore_sessions()
        copied.window.question.assert_not_called()
        copied.window.show_error.assert_not_called()
        self.start.assert_called_once()
        self.assertEqual(copied.sessions, {})

        (first,) = self.tab.sessions.values()
        first.shutdown_silently()
        copied._restore_sessions()
        copied.window.question.assert_not_called()
        (second,) = copied.sessions.values()
        self.assertEqual(first.our_pubkey, second.our_pubkey)
        self.assertEqual(self.start.call_count, 2)

    def test_worker_start_failure_releases_saved_pairing_for_silent_restore(self):
        self.start.side_effect = self._session_start
        with patch.object(Thread, "start", side_effect=RuntimeError("no worker")):
            self.assertFalse(self.tab._connect_uri(self.uri))
        self.assertIn("Pairing was saved", self.tab.window.show_error.call_args.args[0])
        self.start.side_effect = None

        reopened = self.make_tab(self.path)
        reopened._restore_sessions()
        reopened.window.question.assert_not_called()
        self.assertEqual(len(reopened.sessions), 1)

    def test_pairing_identity_stays_owned_during_relay_drain(self):
        self.assertTrue(self.tab._connect_uri(self.uri))
        copy = self.directory / "copy"
        shutil.copyfile(self.path, copy)
        copied = self.make_tab(copy)

        drain = Event()
        relay = Thread(target=drain.wait, daemon=True)
        relay.stop = Mock()
        (first,) = self.tab.sessions.values()
        first.relay_threads.append(relay)
        relay.start()
        try:
            first.shutdown_silently()
            first.shutdown_silently()
            copied._restore_sessions()
            self.assertEqual(copied.sessions, {})
            self.start.assert_called_once()
            relay.stop.assert_called_once()
        finally:
            drain.set()
            relay.join(2)

if __name__ == "__main__":
    unittest.main()
