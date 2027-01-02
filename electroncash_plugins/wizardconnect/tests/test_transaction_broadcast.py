import os
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ._compat import EnterContextMixin

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QVBoxLayout

from electroncash_plugins.wizardconnect import protocol
from electroncash_plugins.wizardconnect.chunk import ChunkReassembler
from electroncash_plugins.wizardconnect.qt import Plugin, WizardConnectTab
from electroncash_plugins.wizardconnect.session_storage import STORAGE_KEY

from electroncash.storage import WalletStorage
from electroncash.transaction import Transaction
from electroncash.util import ServerErrorResponse, TimeoutException

from .test_message_signing import _make_session

class TestTransactionBroadcast(EnterContextMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.wallet_path = str(Path(directory) / "wallet")
        self.wallet = SimpleNamespace(
            has_password=lambda: False, storage=WalletStorage(self.wallet_path)
        )
        self.network = Mock()
        self.network.is_connected.return_value = True
        self.network.broadcast_transaction2.return_value = "txid"
        self.window = SimpleNamespace(network=self.network, show_error=Mock())
        self.session, self.relay = _make_session(self.wallet, lambda *_: None)
        self.tab = SimpleNamespace(
            _pending_sign_requests={},
            _open_dialogs={},
            sessions={self.session.connection_id: self.session},
            status_label=QLabel(),
            wallet=self.wallet,
            print_error=Mock(),
        )
        self.tab._save_uris = lambda: WizardConnectTab._save_uris(self.tab)
        self.plugin = SimpleNamespace(windows={"window": self.tab})
        self.signed = self.enterContext(
            patch(
                "electroncash_plugins.wizardconnect.sign_transaction_ui.tx_bridge.sign_and_serialize",
                return_value="deadbeef",
            )
        )
        self.waiting = self.enterContext(
            patch("electroncash_plugins.wizardconnect.sign_transaction_ui.WaitingDialog")
        )

    def open_request(self, **transaction):
        request = {
            "action": "sign_transaction_request",
            "sequence": 1,
            "time": 1,
            "transaction": transaction,
        }
        key = (self.session.connection_id, request["sequence"])
        self.session.on_sign_request_cb = Mock()
        self.session._process_message(request)
        self.session.on_sign_request_cb.assert_called_once_with(self.session, request)
        self.session.on_sign_request_cb.reset_mock()
        self.tab._pending_sign_requests[key] = (self.session, 1, request)

        dialog = QDialog()
        self.addCleanup(dialog.close)
        dialog.setLayout(QVBoxLayout())
        dialog.tx = SimpleNamespace(ephemeral={"wizardconnect": key})
        dialog.tx_desc = QLabel(dialog)
        dialog.wallet = self.wallet
        dialog.main_window = self.window
        for name in ("sign_button", "broadcast_button", "save_button", "freeze_button"):
            setattr(dialog, name, QPushButton(dialog))
        dialog.buttons = []
        Plugin.transaction_dialog(self.plugin, dialog)
        return request, dialog

    def complete_broadcast(self):
        _, _, task, done, failed = self.waiting.call_args.args
        try:
            result = task()
        except Exception:
            self.assertEqual(self.relay.sent, [])
            failed(sys.exc_info())
        else:
            self.assertEqual(self.relay.sent, [])
            done(result)

    def test_approved_broadcast_uses_signed_bytes_before_reply(self):
        _, dialog = self.open_request(broadcast=True)
        notice = next(
            label
            for label in dialog.findChildren(QLabel)
            if label.text() == "Approving will broadcast this transaction."
        )
        self.assertEqual(notice.textFormat(), Qt.PlainText)
        self.assertTrue(notice.isVisibleTo(dialog))
        self.assertNotEqual(dialog.layout().indexOf(notice), -1)
        self.signed.assert_not_called()
        self.network.broadcast_transaction2.assert_not_called()
        dialog.buttons[0].click()
        self.assertEqual(self.relay.sent, [])
        self.assertFalse(dialog.buttons[0].isEnabled())
        self.complete_broadcast()
        self.network.broadcast_transaction2.assert_called_once()
        sent_tx = self.network.broadcast_transaction2.call_args.args[0]
        self.assertEqual(str(sent_tx), "deadbeef")
        self.assertEqual(self.relay.sent[0]["signedTransaction"], "deadbeef")
        self.assertEqual(dialog.result(), QDialog.Accepted)

    def test_broadcast_reply_uses_completion_time_not_approval_time(self):
        _, dialog = self.open_request(broadcast=True)
        with patch.object(protocol, "time") as clock:
            clock.time.return_value = 100
            dialog.buttons[0].click()
            clock.time.return_value = 140
            self.complete_broadcast()
        self.assertEqual(self.relay.sent[0]["time"], 140)

    def test_approval_without_true_flag_returns_signature_without_broadcast(self):
        for options in ({}, {"broadcast": False}, {"broadcast": "true"}):
            with self.subTest(options=options):
                self.session, self.relay = _make_session(self.wallet, lambda *_: None)
                _, dialog = self.open_request(**options)
                self.assertNotIn(
                    "Approving will broadcast this transaction.",
                    [label.text() for label in dialog.findChildren(QLabel)],
                )
                dialog.buttons[0].click()
                self.assertEqual(self.relay.sent[0]["signedTransaction"], "deadbeef")
                self.assertEqual(dialog.result(), QDialog.Accepted)
        self.waiting.assert_not_called()
        self.network.broadcast_transaction2.assert_not_called()

    def test_rejecting_does_not_sign_or_broadcast(self):
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[1].click()
        self.assertEqual(self.relay.sent[0]["error"], "User rejected")
        self.signed.assert_not_called()
        self.waiting.assert_not_called()
        self.network.broadcast_transaction2.assert_not_called()

    def test_server_rejection_does_not_return_signed_transaction(self):
        self.network.broadcast_transaction2.side_effect = ServerErrorResponse(
            "Invalid signature",
            {"message": "mandatory-script-verify-flag-failed <untrusted>"},
        )
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["signedTransaction"], "")
        self.assertEqual(reply["error"], "Broadcast failed: Invalid signature")
        self.assertNotIn("errorCode", reply)
        self.window.show_error.assert_called_once_with(
            "Broadcast failed: Invalid signature"
        )

    def test_non_mandatory_script_rejection_is_unconfirmed(self):
        self.network.broadcast_transaction2.side_effect = ServerErrorResponse(
            "Non-standard input",
            {"message": "sendrawtransaction failed: non-mandatory-script-verify-flag"},
        )
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["errorCode"], "broadcast_outcome_unknown")
        self.assertEqual(
            reply["error"], "Broadcast outcome unknown: Non-standard input"
        )

    def test_already_known_is_success_when_ec_returns_the_same_transaction(self):
        self.network.broadcast_transaction2.side_effect = ServerErrorResponse(
            "Already in chain", {"message": "transaction already in block chain"}
        )
        self.network.get_raw_tx_for_txid.return_value = (True, "DEADBEEF")
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        lookup = self.network.get_raw_tx_for_txid
        lookup.assert_called_once()
        self.assertEqual(lookup.call_args.args[0], Transaction("deadbeef").txid_fast())
        self.assertEqual(self.relay.sent[0]["signedTransaction"], "deadbeef")
        self.assertNotIn("error", self.relay.sent[0])

    def test_already_known_with_different_transaction_is_unconfirmed(self):
        self.network.broadcast_transaction2.side_effect = ServerErrorResponse(
            "Already in mempool", "txn-already-in-mempool"
        )
        self.network.get_raw_tx_for_txid.return_value = (True, "cafebabe")
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["errorCode"], "broadcast_outcome_unknown")
        self.assertEqual(
            reply["error"], "Broadcast outcome unknown: Already in mempool"
        )

    def test_missing_inputs_after_submit_is_unconfirmed(self):
        self.network.broadcast_transaction2.side_effect = ServerErrorResponse(
            "Missing inputs", {"message": "Missing inputs"}
        )
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["errorCode"], "broadcast_outcome_unknown")
        self.assertEqual(reply["error"], "Broadcast outcome unknown: Missing inputs")

    def test_timeout_reports_unknown_outcome_without_signed_transaction(self):
        self.network.broadcast_transaction2.side_effect = TimeoutException(
            "Server did not answer"
        )
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["signedTransaction"], "")
        self.assertEqual(
            reply["error"],
            "Broadcast outcome unknown: Electron Cash may still broadcast this transaction. "
            "Server did not answer",
        )
        self.network.broadcast_transaction2.assert_called_once()

    def test_offline_electron_cash_returns_an_error(self):
        self.window.network = None
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.assertEqual(self.relay.sent[0]["signedTransaction"], "")
        self.assertEqual(
            self.relay.sent[0]["error"], "Broadcast failed: Electron Cash is offline."
        )
        self.waiting.assert_not_called()

    def test_storage_failure_does_not_launch_a_broadcast(self):
        with patch.object(self.wallet.storage, "write", side_effect=OSError):
            _, dialog = self.open_request(broadcast=True)
            dialog.buttons[0].click()
        self.assertEqual(self.relay.sent[0]["signedTransaction"], "")
        self.assertEqual(
            self.relay.sent[0]["error"],
            "Broadcast failed: Could not save the approval.",
        )
        self.waiting.assert_not_called()

    def cancel(self, *, stale=False):
        self.session._process_message(
            {"action": "sign_cancel", "sequence": 1, "time": 2}, stale_cancel=stale
        )

    def test_cancel_during_save_never_submits(self):
        save = self.tab._save_uris

        def cancel_then_save():
            self.cancel()
            return save()

        self.tab._save_uris = cancel_then_save
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        self.network.broadcast_transaction2.assert_not_called()
        self.assertEqual(self.relay.sent, [])

    def test_cancel_while_worker_is_queued_never_submits(self):
        request, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.cancel(stale=True)
        self.complete_broadcast()
        self.network.broadcast_transaction2.assert_not_called()
        self.assertEqual(self.relay.sent, [])

        # Fill the ordinary saved cancellation history before persisting the cancel.
        with patch.object(protocol, "_SAVED_OUTCOME_LIMIT", 1):
            self.session._process_message(
                dict(request, sequence=2, time=3, transaction={})
            )
            self.session.send_sign_reply(2, protocol.build_user_rejected(2))
            self.session._process_message({"action": "sign_cancel", "sequence": 2})
            self.assertTrue(self.tab._save_uris())
            saved = WalletStorage(self.wallet_path).get(STORAGE_KEY)[0]["sign_outcomes"]
            self.assertEqual(
                [outcome[:2] for outcome in saved], [[2, "cancelled"], [1, "cancelled"]]
            )
            restored, relay = _make_session(
                self.wallet, lambda *_: None, sign_outcomes=saved
            )
        restored.on_sign_request_cb = Mock()
        restored._process_message(dict(request, time=3))
        restored.on_sign_request_cb.assert_not_called()
        self.assertEqual(relay.sent, [])

    def test_cancel_after_submission_starts_does_not_discard_reply(self):
        def broadcast(_tx):
            self.cancel(stale=True)
            self.cancel()
            return "txid"

        request, dialog = self.open_request(broadcast=True)
        self.network.broadcast_transaction2.side_effect = broadcast
        dialog.buttons[0].click()
        self.complete_broadcast()
        self.session._process_message(dict(request, time=3))
        self.assertEqual(
            [reply["signedTransaction"] for reply in self.relay.sent],
            ["deadbeef", "deadbeef"],
        )
        self.network.broadcast_transaction2.assert_called_once()

    def test_reply_requiring_unsupported_chunks_never_submits(self):
        self.signed.return_value = "ab" * 20000
        _, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        reply = self.relay.sent[0]
        self.assertEqual(reply["signedTransaction"], "")
        self.assertIn("dapp does not advertise", reply["error"])
        self.network.broadcast_transaction2.assert_not_called()

    def test_chunk_support_loss_does_not_replace_a_successful_broadcast(self):
        signed_hex = "ab" * 20000
        self.signed.return_value = signed_hex
        ready = {"action": "dapp_ready", "wallet_discovered": True}
        self.session._process_message(
            dict(ready, time=1, extensions={"chunk": {"version": 1}})
        )

        def drop_chunk_support(_tx):
            self.session._process_message(dict(ready, time=2))
            return "txid"

        self.network.broadcast_transaction2.side_effect = drop_chunk_support
        request, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()
        self.assertEqual(self.relay.sent, [])
        self.assertIn(
            "Transaction broadcast, but", self.window.show_error.call_args.args[0]
        )

        self.session._process_message(
            dict(ready, time=3, extensions={"chunk": {"version": 1}})
        )
        self.session._process_message(dict(request, time=4))
        replies = []
        reassembler = ChunkReassembler(replies.append)
        for chunk in self.relay.sent:
            reassembler.ingest(chunk)
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["signedTransaction"], signed_hex)
        self.assertNotIn("error", replies[0])
        self.network.broadcast_transaction2.assert_called_once()

    def test_ordinary_answer_eviction_does_not_expire_broadcast_approval(self):
        request, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()

        with patch.object(protocol, "_SAVED_OUTCOME_LIMIT", 2):
            for sequence in range(2, 5):
                self.session._process_message(
                    dict(request, sequence=sequence, transaction={})
                )
                self.session.send_sign_reply(
                    sequence, protocol.build_sign_error(sequence, "Rejected")
                )
            self.assertTrue(self.tab._save_uris())
            saved = WalletStorage(self.wallet_path).get(STORAGE_KEY)[0]["sign_outcomes"]
            restored, relay = _make_session(
                self.wallet, lambda *_: None, sign_outcomes=saved
            )

        restored.on_sign_request_cb = Mock()
        restored._process_message(dict(request, time=9))
        restored.on_sign_request_cb.assert_not_called()
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")

    def test_approval_cap_rejects_new_broadcast_without_evicting_prior_one(self):
        request, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.complete_broadcast()

        with patch.object(protocol, "_BROADCAST_APPROVAL_LIMIT", 1):
            self.session._process_message(dict(request, sequence=2))
            self.session._process_message(dict(request, time=3))

        self.session.on_sign_request_cb.assert_not_called()
        refusal, replay = self.relay.sent[1:]
        self.assertEqual(refusal["signedTransaction"], "")
        self.assertIn("Broadcast approval limit reached", refusal["error"])
        self.assertEqual(replay["signedTransaction"], "deadbeef")
        self.network.broadcast_transaction2.assert_called_once()

    def test_inflight_and_answered_replays_never_broadcast_again(self):
        request, dialog = self.open_request(broadcast=True)
        dialog.buttons[0].click()
        self.session._process_message(dict(request, time=2))
        self.assertEqual(self.relay.sent, [])
        self.session.on_sign_request_cb.assert_not_called()

        # A process that exits before receiving the result must not re-open approval.
        saved = WalletStorage(self.wallet_path).get(STORAGE_KEY)[0]["sign_outcomes"]
        restored, relay = _make_session(
            self.wallet, lambda *_: None, sign_outcomes=saved
        )
        restored.on_sign_request_cb = Mock()
        restored._process_message(dict(request, time=3))
        restored.on_sign_request_cb.assert_not_called()
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")

        self.complete_broadcast()
        self.session._process_message(dict(request, time=4))
        self.assertEqual(
            [reply["signedTransaction"] for reply in self.relay.sent],
            ["deadbeef", "deadbeef"],
        )
        self.session.on_sign_request_cb.assert_not_called()
        self.network.broadcast_transaction2.assert_called_once()
