import re
import traceback

from PyQt5.QtCore import QEvent, QObject, Qt, QTimer
from PyQt5.QtWidgets import QLabel, QPushButton

from electroncash.i18n import _
from electroncash.transaction import Transaction
from electroncash.util import ServerErrorResponse, TimeoutException, TxHashMismatch
from electroncash_gui.qt.util import WaitingDialog

from . import protocol, tx_bridge, ui_style
from .message_signing import display_line

_ALREADY_KNOWN = (
    "already-known",
    "already known",
    "txn-already-in-mempool",
    "already in mempool",
    "already in the mempool",
    "already have transaction",
    "transaction already in block chain",
    "transaction already in the blockchain",
)

# Only clear validation failures are definite. Missing inputs, conflicts, and
# backend failures can also follow an earlier successful submission.
_DEFINITE_REJECTION = re.compile(
    r"(?<![\w-])(?:mandatory-script-verify-flag-failed"
    r"|upgrade-conditional-script-failure"
    r"|bad-txns-inputs-duplicate"
    r"|bad-txns-prevout-null"
    r"|bad-txns-vin-empty"
    r"|bad-txns-vout-empty"
    r"|bad-txns-vout-negative"
    r"|bad-txns-vout-toolarge"
    r"|bad-txns-txouttotal-toolarge"
    r"|bad-txns-in-belowout"
    r"|bad-txns-oversize"
    r"|bad-txns-undersize"
    r"|bad-tx-coinbase"
    r"|tx decode failed)(?![\w-])"
)


class _UnconfirmedBroadcast(Exception):
    """The server response cannot establish whether the transaction is out."""


def _broadcast(network, tx):
    try:
        network.broadcast_transaction2(tx)
    except ServerErrorResponse as error:
        raw_error = error.server_msg
        if isinstance(raw_error, dict):
            raw_error = raw_error.get("message")
        reason = raw_error.casefold() if isinstance(raw_error, str) else ""
        if any(marker in reason for marker in _ALREADY_KNOWN):
            # The duplicate error alone does not identify the transaction.
            found, raw_tx = network.get_raw_tx_for_txid(tx.txid_fast(), timeout=10)
            if found and isinstance(raw_tx, str) and raw_tx.lower() == str(tx):
                return
        elif _DEFINITE_REJECTION.search(reason):
            raise
        raise _UnconfirmedBroadcast(str(error)) from error


class _DialogClosedFilter(QObject):
    """Watch close() because EC's TxDialog may not emit finished."""

    def __init__(self, dialog, on_closed):
        super().__init__(dialog)
        self._dialog = dialog
        self._on_closed = on_closed
        dialog.installEventFilter(self)

    def eventFilter(self, obj, event):  # pylint: disable=invalid-name
        if obj is self._dialog and event.type() == QEvent.Close:
            # The close may still be refused; check once it has been handled.
            QTimer.singleShot(0, self._check_closed)
        return False

    def _check_closed(self):
        if not self._dialog.isVisible():
            self._on_closed()


def configure_dialog(d, tab, request_key, session, sequence, sign_request):
    """Replace the transaction dialog's actions with Approve and Reject."""
    # Electron Cash updates the text but keeps this format.
    d.tx_desc.setTextFormat(Qt.PlainText)

    name = display_line(session.dapp_name, 64)
    requester = (
        _("Requested by: %s (name provided by the dapp)") % name
        if name
        else _("Requested by: Unnamed dapp")
    )
    details = [requester]
    note = display_line(sign_request["transaction"].get("userPrompt"))
    if note:
        details.append(_("Note from the dapp: %s") % note)
    layout = d.layout()
    for row, text in enumerate(details):
        label = QLabel(text)
        label.setTextFormat(Qt.PlainText)
        label.setWordWrap(True)
        label.setTextInteractionFlags(
            Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard
        )
        label.setFocusPolicy(Qt.StrongFocus)
        layout.insertWidget(row, label)

    d.sign_button.hide()
    d.broadcast_button.hide()
    d.save_button.hide()
    d.freeze_button.hide()

    broadcast = sign_request["transaction"].get("broadcast") is True
    if broadcast:
        notice = QLabel(_("Approving will broadcast this transaction."))
        notice.setTextFormat(Qt.PlainText)
        layout.addWidget(notice)

    approve_style, reject_style = ui_style.dialog_button_styles()
    approve_btn = QPushButton(_("&Approve"), d)
    approve_btn.setAutoDefault(False)
    approve_btn.setCursor(Qt.PointingHandCursor)
    approve_btn.setStyleSheet(approve_style)
    reject_btn = QPushButton(_("&Reject"), d)
    reject_btn.setDefault(True)
    reject_btn.setFocus()
    reject_btn.setCursor(Qt.PointingHandCursor)
    reject_btn.setStyleSheet(reject_style)
    answered = False

    def session_gone():
        if session.has_pending_sign_request(sequence):
            return False
        d.reject()
        return True

    def send_reply(reply, queue_error):
        nonlocal answered
        answered = True
        try:
            queued = session.send_sign_reply(sequence, reply)
        except Exception as e:
            d.reject()
            d.main_window.show_error(queue_error + display_line(str(e)))
            return False
        if not queued:
            d.reject()
        return queued

    def signed(signed_hex, *, broadcasted=False):
        reply = protocol.build_sign_response(sequence, signed_hex)
        if broadcasted:
            status = _("Transaction broadcast")
            queue_error = _(
                "Transaction broadcast, but the reply could not be queued: "
            )
        else:
            status = _("Transaction signed")
            queue_error = _("Could not queue the signed transaction: ")
        if send_reply(reply, queue_error):
            tab.status_label.setText(status)
            d.accept()

    def broadcast_failed(reason, *, uncertain=False):
        message = (
            _("Broadcast outcome unknown: ") if uncertain else _("Broadcast failed: ")
        ) + reason
        if send_reply(
            protocol.build_sign_error(
                sequence, message, "broadcast_outcome_unknown" if uncertain else None
            ),
            _("Could not queue the broadcast error: "),
        ):
            d.reject()
            d.main_window.show_error(display_line(message))

    def broadcast_error(exc_info):
        error = exc_info[1]
        if isinstance(error, (ServerErrorResponse, protocol.RelayMessageTooLarge)):
            broadcast_failed(str(error))
        elif isinstance(error, TimeoutException):
            # EC keeps unanswered requests and retries them on reconnect.
            broadcast_failed(
                _("Electron Cash may still broadcast this transaction.")
                + " "
                + str(error),
                uncertain=True,
            )
        elif isinstance(error, (TxHashMismatch, _UnconfirmedBroadcast)):
            broadcast_failed(str(error), uncertain=True)
        else:
            broadcast_failed(_("Could not confirm the broadcast."), uncertain=True)

    def broadcast_transaction(signed_hex):
        nonlocal answered
        network = d.main_window.network
        if network is None or not network.is_connected():
            broadcast_failed(_("Electron Cash is offline."))
            return
        try:
            if not session.begin_sign_broadcast(sequence):
                d.reject()
                return
        except protocol.BroadcastApprovalLimit as e:
            broadcast_failed(str(e))
            return
        answered = True
        # Persist the approval before contacting the network.
        if not tab._save_uris():
            broadcast_failed(_("Could not save the approval."))
            return
        approve_btn.setEnabled(False)
        reject_btn.setEnabled(False)

        tx = Transaction(signed_hex)
        reply = protocol.build_sign_response(sequence, signed_hex)

        def submit():
            if not session.start_sign_broadcast(sequence, reply):
                return False
            _broadcast(network, tx)
            return True

        def submitted(sent):
            if sent:
                signed(signed_hex, broadcasted=True)
            else:
                d.reject()

        WaitingDialog(
            d,
            _("Broadcasting transaction..."),
            submit,
            submitted,
            broadcast_error,
            disable_escape_key=True,
        )

    def on_approve():
        if session_gone():
            return
        try:
            password = None
            if d.wallet.has_password():
                password = d.main_window.password_dialog(
                    _("Enter password to sign the transaction:"), parent=d
                )
                if password is None or session_gone():
                    return
            signed_hex = tx_bridge.sign_and_serialize(sign_request, d.wallet, password)
        except Exception as e:
            traceback.print_exc()
            if send_reply(
                protocol.build_sign_error(sequence, "signing failed"),
                _("Could not queue the signing error: "),
            ):
                d.show_error(_("Signing failed: ") + display_line(str(e)))
            return
        if broadcast:
            broadcast_transaction(signed_hex)
        else:
            signed(signed_hex)

    def on_reject():
        if send_reply(
            protocol.build_user_rejected(sequence), _("Could not queue the rejection: ")
        ):
            d.reject()

    approve_btn.clicked.connect(on_approve)
    reject_btn.clicked.connect(on_reject)
    d.buttons[:] = [approve_btn, reject_btn]
    tab._open_dialogs[request_key] = d

    def cleanup_dialog():
        # Dapp cancel and disconnect take the dialog out of this map first.
        if tab._open_dialogs.pop(request_key, None) is not None and not answered:
            session.send_sign_reply(sequence, protocol.build_user_rejected(sequence))

    d.finished.connect(cleanup_dialog)
    _DialogClosedFilter(d, cleanup_dialog)
