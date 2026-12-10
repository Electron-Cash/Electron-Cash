import base64
import contextlib
import os
import sys
import unittest

from ast import literal_eval
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import Mock, patch
from weakref import ref

from ._compat import EnterContextMixin

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from PyQt5 import sip
from PyQt5.QtCore import QBuffer, QIODevice, Qt
from PyQt5.QtGui import QImage, QPixmap
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QLabel,
    QMainWindow,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from electroncash import bitcoin
from electroncash.address import Address
from electroncash.keystore import from_seed
from electroncash.storage import WalletStorage
from electroncash_gui.qt import transaction_dialog

from electroncash_plugins.wizardconnect import protocol, session_storage
from electroncash_plugins.wizardconnect.dapp_icons import decode_data_uri, decode_pixmap
from electroncash_plugins.wizardconnect.qt import ConnectionCard, Plugin, WizardConnectTab
from electroncash_plugins.wizardconnect.sign_message_ui import SignMessageDialog, handle_request
from .test_message_signing import SEED, _make_session

class TestDappText(EnterContextMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def test_card_name_is_plain_on_creation_and_update(self):
        session = SimpleNamespace(
            connection_id="example",
            dapp_name="<b>Example</b>\n\u202e  wallet",
            dapp_pubkey_hex="aa" * 32,
            state="active",
        )
        card = ConnectionCard(session, QPixmap())
        self.addCleanup(card.close)
        self.assertEqual(card._name_label.textFormat(), Qt.PlainText)
        self.assertEqual(card._name_label.text(), "<b>Example</b> wallet")

        session.dapp_name = "<b>" + "a" * 100
        card.update_session(session)
        self.assertEqual(card._name_label.textFormat(), Qt.PlainText)
        self.assertEqual(card._name_label.text(), "<b>" + "a" * 60 + "…")

    def _open_restored_transaction_request(
        self, transaction, dapp_name=None, wallet_label=None
    ):
        window = Mock(
            tabs=QTabWidget(),
            tx_external_keypairs={},
            is_fetch_input_data=Mock(return_value=False),
            pop_top_level_window=Mock(side_effect=ValueError),
        )
        wallet_path = str(Path(self.enterContext(TemporaryDirectory())) / "wallet")
        window.wallet.storage = WalletStorage(wallet_path)
        window.wallet.get_tx_height.return_value = (0, 0, 0)
        window.wallet.get_tx_extended_info.return_value = (
            SimpleNamespace(spends_coins_mine=[]),
            (None, "Unsigned", wallet_label, False, None, 1, 0, 0, 0, 0, None, []),
        )
        tx = Mock(
            ephemeral={},
            raw=None,
            locktime=0,
            inputs=Mock(return_value=[]),
            outputs=Mock(return_value=[]),
            fetched_inputs=Mock(return_value=[]),
            estimated_size=Mock(return_value=100),
        )
        saved_session, relay = _make_session(
            window.wallet, lambda *_: None, advertised_xpubs=[]
        )
        session_storage.save_new_session(window.wallet.storage, saved_session)
        plugin = SimpleNamespace(windows={}, config=None, wc_pixmap=QPixmap(32, 32))
        registered_at_start = []

        def start_relay(_session):
            registered_at_start.append(plugin.windows.get(window))

        with patch.object(
            protocol.WizardConnectSession,
            "start",
            autospec=True,
            side_effect=start_relay,
        ):
            Plugin.on_new_window(plugin, window)
        self.addCleanup(Plugin.on_close_window, plugin, window)
        tab = plugin.windows[window]
        (session,) = tab.sessions.values()
        self.assertEqual(registered_at_start, [tab])
        session.dapp_name = dapp_name
        session.relay_threads.append(relay)
        self.addCleanup(session.relay_threads.clear)

        def run_hook(name, dialog):
            if name == "transaction_dialog":
                Plugin.transaction_dialog(plugin, dialog)

        request = {
            "action": "sign_transaction_request",
            "sequence": 1,
            "time": 1,
            "transaction": transaction,
        }
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("electroncash_plugins.wizardconnect.qt.tx_bridge.build_ec_tx", return_value=tx))
            stack.enter_context(patch.object(transaction_dialog, "run_hook", side_effect=run_hook))
            session._process_message(request)
            dialog = tab._open_dialogs[session.connection_id, 1]
            self.addCleanup(dialog.close)
        return dialog, session, relay

    def test_transaction_requester_and_note_remain_separate_after_refresh(self):
        note = "<b>Example</b>\r\nFee:\u2069 1\ufdd0\ufdd1OK\uffff"
        for wallet_label in (None, "Wallet label"):
            with self.subTest(wallet_label=wallet_label):
                dialog, session, _relay = self._open_restored_transaction_request(
                    {"userPrompt": note},
                    dapp_name="<i>Pairing</i>\n\u202e wallet",
                    wallet_label=wallet_label,
                )
                details = (
                    "Requested by: <i>Pairing</i> wallet (name provided by the dapp)",
                    "Note from the dapp: <b>Example</b> Fee: 1 OK",
                )
                for refresh in (False, True):
                    if refresh:
                        dialog.update()
                    self.assertEqual(
                        dialog.tx_desc.text() if dialog.tx_desc.isVisible() else None,
                        "Description: Wallet label" if wallet_label else None,
                    )
                    labels = {
                        label.text(): label for label in dialog.findChildren(QLabel)
                    }
                    for text in details:
                        self.assertTrue(labels[text].isVisible())
                        self.assertEqual(labels[text].textFormat(), Qt.PlainText)
                    self.assertFalse(
                        any(session.dapp_pubkey_hex in text for text in labels)
                    )
                    requester, note_label = (labels[text] for text in details)
                    self.assertLess(requester.y(), note_label.y())
                self.assertIs(dialog.focusWidget(), dialog.buttons[1])
                for _ in dialog.findChildren(QWidget):
                    QTest.keyClick(dialog.focusWidget(), Qt.Key_Tab)
                    if dialog.focusWidget() is requester:
                        break
                self.assertIs(dialog.focusWidget(), requester)
                QTest.keyClick(requester, Qt.Key_A, Qt.ControlModifier)
                self.assertEqual(requester.selectedText(), details[0])

    def test_transaction_enter_rejects_even_when_approve_has_focus(self):
        for focused, key in ((False, Qt.Key_Return), (True, Qt.Key_Enter)):
            with self.subTest(focused=focused):
                dialog, session, relay = self._open_restored_transaction_request(
                    {"broadcast": True},
                )
                approve, reject = dialog.buttons
                labels = {label.text() for label in dialog.findChildren(QLabel)}
                self.assertIn("Requested by: Unnamed dapp", labels)
                self.assertFalse(
                    any(session.dapp_pubkey_hex in text for text in labels)
                )
                self.assertFalse(any(text.startswith("Note from") for text in labels))
                self.assertIs(dialog.focusWidget(), reject)
                if focused:
                    approve.setFocus()
                    self.assertIs(dialog.focusWidget(), approve)
                with patch(
                    "electroncash_plugins.wizardconnect.sign_transaction_ui.tx_bridge.sign_and_serialize"
                ) as sign:
                    QTest.keyClick(dialog.focusWidget(), key)
                sign.assert_not_called()
                self.assertFalse(dialog.isVisible())
                self.assertEqual(
                    [reply["error"] for reply in relay.sent], ["User rejected"]
                )

    def test_icon_requires_supported_format_and_bounded_dimensions(self):
        def png(width, height):
            image = QImage(width, height, QImage.Format_RGB32)
            image.fill(Qt.red)
            buffer = QBuffer()
            buffer.open(QIODevice.WriteOnly)
            self.assertTrue(image.save(buffer, "PNG"))
            return bytes(buffer.data())

        small = png(16, 16)
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"/>'
        data_uri = "data:image/PNG;base64," + base64.b64encode(small).decode()
        self.assertEqual(decode_pixmap(decode_data_uri(data_uri)).width(), 16)
        for raw in (svg, png(1025, 1024)):
            self.assertTrue(decode_pixmap(raw).isNull())
            data_uri = "data:image/png;base64," + base64.b64encode(raw).decode()
            self.assertTrue(decode_pixmap(decode_data_uri(data_uri)).isNull())

    def test_icon_worker_finishes_after_tab_is_destroyed(self):
        started = Event()
        release = Event()
        window = Mock()
        workers = []

        def spawn(**kwargs):
            worker = Thread(**kwargs)
            workers.append(worker)
            return worker

        def fetch(_url, _get_proxy):
            started.set()
            if not release.wait(2):
                raise TimeoutError("Test did not release the worker")
            return b"icon"

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(WizardConnectTab, "_restore_sessions"))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons._fetch_icon", side_effect=fetch))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.dapp_icons.Thread", side_effect=spawn))
            worker_error = stack.enter_context(patch("threading.excepthook"))
            tab = WizardConnectTab(
                window, SimpleNamespace(wc_pixmap=QPixmap(), config={})
            )
            tab.sessions["example"] = Mock(connection_id="example", retired=False)
            tab._load_dapp_icon("example", "https://example.com/icon.png")
            tab._load_dapp_icon("example", "https://example.com/icon.png")
            try:
                self.assertEqual(len(workers), 1)
                self.assertTrue(started.wait(2))
                sip.delete(tab)
            finally:
                release.set()
                for worker in workers:
                    worker.join(2)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            worker_error.assert_not_called()
            self.app.processEvents()

    def test_retired_icon_result_is_not_decoded_and_cached_icon_is_evicted(self):
        with patch.object(WizardConnectTab, "_restore_sessions"):
            tab = WizardConnectTab(
                Mock(), SimpleNamespace(wc_pixmap=QPixmap(), config={})
            )
        self.addCleanup(sip.delete, tab)
        tab._save_uris = Mock()
        for operation in (tab._on_disconnect, tab._on_remote_disconnect, tab.close_all):
            with self.subTest(operation=operation.__name__):
                session = Mock(connection_id="example", retired=False)
                tab.sessions["example"] = session
                card = tab._cards["example"] = Mock()
                session_ref = ref(session)
                with patch(
                    "electroncash_plugins.wizardconnect.qt.decode_pixmap", return_value=QPixmap(2, 2)
                ) as decode:
                    tab._on_icon_fetched(session_ref, b"icon")
                    card.set_dapp_pixmap.assert_called_once()
                    session.retired = True
                    tab._on_icon_fetched(session_ref, b"retired")
                    if operation == tab.close_all:
                        operation()
                    else:
                        operation("example")
                    tab._on_icon_fetched(session_ref, b"disconnected")
                    # A replacement pairing must not receive the retired
                    # pairing's result even if it reused the same ID.
                    tab.sessions["example"] = Mock(
                        connection_id="example", retired=False
                    )
                    session.retired = False
                    tab._on_icon_fetched(session_ref, b"stale")
                    decode.assert_called_once_with(b"icon")
                self.assertNotIn(session, tab._dapp_icons)

    def test_retained_disconnected_card_no_longer_shows_a_retired_icon(self):
        with patch.object(WizardConnectTab, "_restore_sessions"):
            tab = WizardConnectTab(
                Mock(), SimpleNamespace(wc_pixmap=QPixmap(32, 32), config={})
            )
        self.addCleanup(sip.delete, tab)
        tab._save_uris = Mock(return_value=False)
        session = Mock(
            connection_id="example", retired=False, dapp_name="Example", state="active"
        )
        tab.sessions[session.connection_id] = session
        tab._add_connection_card(session)
        card = tab._cards[session.connection_id]
        icon = QPixmap(2, 2)
        with patch("electroncash_plugins.wizardconnect.qt.decode_pixmap", return_value=icon):
            tab._on_icon_fetched(ref(session), b"icon")
        self.assertIs(card._paired._dapp_pm, icon)

        session.retired = True
        session.state = "disconnected"
        tab._on_remote_disconnect(session.connection_id)
        self.assertIs(tab._cards[session.connection_id], card)
        self.assertIsNone(card._paired._dapp_pm)
        self.assertNotIn(session, tab._dapp_icons)

    def test_outpoint_with_line_break_sends_error_instead_of_opening_dialog(self):
        session = Mock(retired=False)
        window = Mock()
        tab = SimpleNamespace(
            window=window,
            wallet=Mock(get_keystores=Mock(return_value=[object()])),
            sessions={"example": session},
            _pending_sign_requests={},
        )
        raw_input = {"outpointTransactionHash": "AA\n" + "AA" * 31, "outpointIndex": 0}
        request = {
            "sequence": 1,
            "transaction": {"transaction": {"inputs": [raw_input]}},
        }
        with contextlib.ExitStack() as stack:
            show_transaction = stack.enter_context(patch("electroncash_plugins.wizardconnect.qt.show_transaction"))
            stack.enter_context(patch("electroncash_plugins.wizardconnect.qt.traceback.print_exc"))
            WizardConnectTab._on_sign_request(tab, "example", request)
        show_transaction.assert_not_called()
        sequence, response = session.send_sign_reply.call_args.args
        self.assertEqual(sequence, 1)
        self.assertEqual(response["error"], "transaction parsing failed")

class TestSignMessageDialog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QMainWindow()
        self.addCleanup(self.window.close)
        self.window.statusBar()
        self.keystore = from_seed(SEED, "", seed_type="bip39")
        wallet = SimpleNamespace(
            has_password=lambda: False,
            get_keystores=lambda: [self.keystore],
            thread=SimpleNamespace(add=self.run_task),
        )
        self.session, self.relay = _make_session(wallet, lambda s, r: None)
        self.session.dapp_name = "Example dapp"
        self.session._on_relay_status("connected")
        ready = self.relay.sent.pop()
        change_xpub = next(
            path["xpub"]
            for path in ready["session"]["hdwalletv1"]["paths"]
            if path["name"] == "change"
        )
        leaf = bitcoin.bip32_public_derivation(change_xpub, "", "/4")
        self.advertised_signer = Address.from_pubkey(bitcoin.deserialize_xpub(leaf)[-1])
        self.tab = SimpleNamespace(
            window=self.window,
            wallet=wallet,
            sessions={"example": self.session},
            _open_dialogs={},
            status_label=QLabel(self.window),
        )
        self.request = {
            "action": "sign_message_request",
            "sequence": 1,
            "message": "Sign in\r\nnonce: 7\u200b\U000e0100 literal \\r é",
            "userPrompt": "This note is not part of the message.",
            "path": "change",
            "addressIndex": 4,
        }

    @staticmethod
    def run_task(task, on_success, on_error):
        try:
            result = task()
        except Exception:
            on_error(sys.exc_info())
        else:
            on_success(result)

    def run_request(self, interact, retire=None):
        self.session._process_message(self.request)
        if retire:
            self.session._process_message({"action": retire, "sequence": 1})
        with patch.object(SignMessageDialog, "exec_", new=interact):
            handle_request(self.tab, "example", self.request)
        return self.relay.sent[0] if self.relay.sent else None

    def test_enter_on_sign_does_not_sign_and_rejection_is_visible(self):
        def press_enter(dialog):
            dialog.show()
            dialog.approve_btn.setFocus()
            QTest.keyClick(dialog.approve_btn, Qt.Key_Return)
            self.assertFalse(dialog.isVisible())
            return dialog.result()

        reply = self.run_request(press_enter)
        self.assertEqual(reply["error"], "User rejected")
        self.assertEqual(
            self.window.statusBar().currentMessage(), "Sign request rejected"
        )

    def test_dapp_note_and_name_are_plain_single_lines(self):
        self.session.dapp_name = "<b>Example</b>\u2028wallet"
        self.request["userPrompt"] = "<b>Note</b>\n\x00\u200b\u202e  Fee: 1"

        def inspect(dialog):
            labels = {label.text(): label for label in dialog.findChildren(QLabel)}
            for text in (
                "Note from the dapp: <b>Note</b> Fee: 1",
                "Requested by: <b>Example</b> wallet (name provided by the dapp)",
            ):
                self.assertIn(text, labels)
                self.assertEqual(labels[text].textFormat(), Qt.PlainText)
            return QDialog.Rejected

        self.run_request(inspect)

    def test_exact_disclosure_matches_signed_message_and_address(self):
        def inspect_and_sign(dialog):
            message_bytes = self.request["message"].encode("utf-8")
            labels = [label.text() for label in dialog.findChildren(QLabel)]
            self.assertIn(
                "This message contains invisible or control characters.", labels
            )
            address = next(text for text in labels if text.startswith("bitcoincash:"))
            checkbox = dialog.findChild(QCheckBox)
            self.assertIn(f"{len(message_bytes)} UTF-8 bytes", checkbox.text())
            checkbox.click()
            exact = next(
                edit
                for edit in dialog.findChildren(QPlainTextEdit)
                if edit.accessibleName() == "Exact message (escaped)"
            )
            self.signed_bytes = literal_eval(exact.toPlainText()).encode("utf-8")
            self.assertEqual(self.signed_bytes, message_bytes)
            self.shown_address = Address.from_string(address)
            self.assertEqual(self.shown_address, self.advertised_signer)
            dialog.approve_btn.click()
            return dialog.result()

        reply = self.run_request(inspect_and_sign)
        self.assertEqual(Address.from_string(reply["address"]), self.shown_address)
        signature = base64.b64decode(reply["signature"])
        self.assertTrue(
            bitcoin.verify_message(self.shown_address, signature, self.signed_bytes)
        )
        self.assertEqual(self.window.statusBar().currentMessage(), "Message signed")

    def test_request_cancelled_before_queued_ui_handler_never_prompts(self):
        def unexpected_prompt(_dialog):
            self.fail("The request was already cancelled by the protocol")

        self.assertIsNone(self.run_request(unexpected_prompt, retire="sign_cancel"))

    def test_cancellation_while_worker_is_queued_skips_signing(self):
        def approve_then_cancel(dialog):
            dialog.approve_btn.click()
            self.session._process_message({"action": "sign_cancel", "sequence": 1})
            task = self.tab.wallet.thread.add.call_args
            self.run_task(*task.args, **task.kwargs)
            return dialog.result()

        self.tab.wallet.thread.add = Mock()
        with patch.object(self.keystore, "sign_message") as sign:
            self.assertIsNone(self.run_request(approve_then_cancel))
        sign.assert_not_called()

    def test_rotation_before_prompt_refuses_the_advertised_key_mismatch(self):
        self.keystore = from_seed(SEED, "new key", seed_type="bip39")

        def unexpected_prompt(_dialog):
            self.fail("The current key no longer matches wallet_ready")

        with patch.object(self.keystore, "sign_message") as sign:
            reply = self.run_request(unexpected_prompt)
        sign.assert_not_called()
        self.assertEqual(
            reply["error"], "The wallet signing key no longer matches wallet_ready"
        )
        self.assertNotIn("signature", reply)

    def test_rotation_after_prompt_refuses_without_signing_with_new_key(self):
        replacement = from_seed(SEED, "new key", seed_type="bip39")
        self.window.show_error = Mock()

        def approve_after_rotation(dialog):
            self.keystore = replacement
            dialog.approve_btn.click()
            return dialog.result()

        with patch.object(replacement, "sign_message") as sign:
            reply = self.run_request(approve_after_rotation)
        sign.assert_not_called()
        self.assertEqual(reply["error"], "Signing failed")
        self.assertNotIn("signature", reply)

    def test_message_reply_failure_has_a_separate_error_notice(self):
        self.relay.send_message = Mock(side_effect=RuntimeError("Queue closed"))
        self.window.show_error = Mock()

        def sign(dialog):
            dialog.approve_btn.click()
            return dialog.result()

        self.run_request(sign)
        self.window.show_error.assert_called_once_with(
            "Message signed, but the reply could not be queued"
        )
        self.relay.send_message.assert_called_once()

    def test_transaction_reply_failure_closes_the_dialog(self):
        request = {
            "action": "sign_transaction_request",
            "sequence": 1,
            "transaction": {},
        }
        self.session._process_message(request)
        self.relay.send_message = Mock(side_effect=RuntimeError("Queue closed"))
        self.tab._pending_sign_requests = {("example", 1): (self.session, 1, request)}
        self.window.show_error = Mock()

        dialog = QDialog(self.window)
        dialog.setLayout(QVBoxLayout())
        dialog.tx = SimpleNamespace(ephemeral={"wizardconnect": ("example", 1)})
        dialog.tx_desc = QLabel(dialog)
        dialog.wallet = self.tab.wallet
        dialog.main_window = self.window
        dialog.buttons = []
        for name in ("sign_button", "broadcast_button", "save_button", "freeze_button"):
            setattr(dialog, name, QPushButton(dialog))
        Plugin.transaction_dialog(
            SimpleNamespace(windows={self.window: self.tab}), dialog
        )
        dialog.show()

        with patch(
            "electroncash_plugins.wizardconnect.sign_transaction_ui.tx_bridge.sign_and_serialize",
            return_value="deadbeef",
        ):
            dialog.buttons[0].click()

        self.assertFalse(dialog.isVisible())
        self.window.show_error.assert_called_once_with(
            "Could not queue the signed transaction: Queue closed"
        )
        self.relay.send_message.assert_called_once()
