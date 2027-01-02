# WizardConnect sign_message UI: approval dialog and signing flow.
# Kept out of qt.py, which is already near pylint's module-size limit.

import traceback

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from electroncash.i18n import _
from electroncash_gui.qt.util import ColorScheme

from . import message_signing
from . import ui_style
from .message_signing import display_line


class SignMessageDialog(QDialog):
    """Approval prompt for a WizardConnect sign_message request.

    on_approve returns True once signing starts.
    """

    def __init__(self, parent, dapp_name, message, user_prompt, address, on_approve):
        super().__init__(parent)
        self._on_approve = on_approve
        self.setWindowTitle(_("WizardConnect: Sign message"))
        self.setModal(True)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.message_edit = QPlainTextEdit()
        self.message_edit.setReadOnly(True)
        self.message_edit.setPlainText(message)
        self.message_edit.setMinimumHeight(140)
        mono = QFont("Monospace")
        mono.setStyleHint(QFont.Monospace)
        self.message_edit.setFont(mono)
        self.message_edit.setTabChangesFocus(True)
        dark = ColorScheme.dark_scheme
        self.message_edit.setStyleSheet(
            f"QPlainTextEdit {{ background:{'#2D2D2D' if dark else '#F7F7F7'};"
            f" border:1px solid {'#404040' if dark else '#D0D0D0'};"
            f" border-radius:4px; padding:6px;"
            f" color:{'#EEE' if dark else '#333'}; }}"
        )
        message_caption = QLabel(_("Message to sign:"))
        message_caption.setBuddy(self.message_edit)
        lay.addWidget(message_caption)
        lay.addWidget(self.message_edit, 1)

        warnings = message_signing.message_warnings(message)
        if warnings:
            warning = QLabel("\n".join(warnings))
            warning.setTextFormat(Qt.PlainText)
            warning.setWordWrap(True)
            font = warning.font()
            font.setBold(True)
            warning.setFont(font)
            lay.addWidget(warning)

        show_exact = QCheckBox(
            _("Show exact message (%d UTF-8 bytes)") % len(message.encode("utf-8"))
        )
        exact_edit = QPlainTextEdit()
        exact_edit.setReadOnly(True)
        exact_edit.setTabChangesFocus(True)
        exact_edit.setFont(mono)
        exact_edit.setAccessibleName(_("Exact message (escaped)"))
        exact_edit.hide()

        def toggle_exact(visible):
            if visible and exact_edit.document().isEmpty():
                exact_edit.setPlainText(ascii(message))
            exact_edit.setVisible(visible)

        show_exact.toggled.connect(toggle_exact)
        lay.addWidget(show_exact)
        lay.addWidget(exact_edit, 1)

        user_prompt = display_line(user_prompt)
        if user_prompt:
            prompt = QLabel(_("Note from the dapp: ") + user_prompt)
            prompt.setTextFormat(Qt.PlainText)
            prompt.setWordWrap(True)
            prompt.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lay.addWidget(prompt)

        dapp_name = display_line(dapp_name, 64)
        dapp_label = QLabel(
            _("Requested by: %s (name provided by the dapp)") % dapp_name
            if dapp_name
            else _("Requested by: Unnamed dapp")
        )
        dapp_label.setTextFormat(Qt.PlainText)
        dapp_label.setWordWrap(True)
        lay.addWidget(dapp_label)

        addr_caption = QLabel(_("Signing address:"))
        lay.addWidget(addr_caption)
        addr_label = QLabel(address)
        addr_label.setTextFormat(Qt.PlainText)
        addr_label.setFont(mono)
        addr_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(addr_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)

        approve_style, reject_style = ui_style.dialog_button_styles()

        reject_btn = QPushButton(_("&Reject"))
        reject_btn.setDefault(True)
        reject_btn.setCursor(Qt.PointingHandCursor)
        reject_btn.setStyleSheet(reject_style)
        reject_btn.clicked.connect(self.reject)
        buttons.addWidget(reject_btn)

        self.approve_btn = QPushButton(_("&Sign"))
        self.approve_btn.setAutoDefault(False)
        self.approve_btn.setCursor(Qt.PointingHandCursor)
        self.approve_btn.setStyleSheet(approve_style)
        self.approve_btn.clicked.connect(self._approve)
        buttons.addWidget(self.approve_btn)

        lay.addLayout(buttons)

    def _approve(self):
        if self._on_approve():
            self.approve_btn.setEnabled(False)


def handle_request(tab, connection_id, request):
    """Prompt for approval, then sign the message and reply to the dapp."""
    sequence = request["sequence"]
    session = tab.sessions.get(connection_id)
    if session is None or not session.has_pending_sign_request(sequence):
        return
    request_key = (connection_id, sequence)
    message = request["message"]

    try:
        key = session.advertised_signing_key(
            request.get("path"), request.get("addressIndex")
        )
    except message_signing.AdvertisedKeyMismatch:
        _reply_error(
            session, sequence, "The wallet signing key no longer matches wallet_ready"
        )
        return
    except Exception:
        traceback.print_exc()
        _reply_error(session, sequence, "Could not derive the signing key")
        return
    address, _pubkey, path, index = key

    def show_outcome(text):
        tab.status_label.setText(text)
        tab.window.statusBar().showMessage(text, 10000)

    def on_signed(result):
        if tab._open_dialogs.pop(request_key, None) is not d:
            return
        if result is None:
            d.reject()
            return
        try:
            queued = session.send_sign_reply(
                sequence, message_signing.build_response(sequence, result)
            )
        except Exception:
            traceback.print_exc()
            d.accept()
            tab.window.show_error(
                _("Message signed, but the reply could not be queued")
            )
        else:
            if not queued:
                d.reject()
                return
            show_outcome(_("Message signed"))
            d.accept()

    def on_signing_error(exc_info):
        if tab._open_dialogs.pop(request_key, None) is not d:
            return
        traceback.print_exception(*exc_info)
        queued = _reply_error(session, sequence, "Signing failed")
        d.accept()
        if queued:
            tab.window.show_error(_("Signing failed"))

    def on_approve():
        if not session.has_pending_sign_request(sequence):
            return False
        if tab._open_dialogs.get(request_key) is not d:
            return False
        password = None
        if tab.wallet.has_password():
            password = tab.window.password_dialog(
                _("Enter password to sign the message:"), parent=d
            )
            if password is None or tab._open_dialogs.get(request_key) is not d:
                return False

        def task():
            if session.has_pending_sign_request(sequence):
                return message_signing.sign_message(
                    tab.wallet, message, password, path, index, expected_key=key
                )
            return None

        tab.wallet.thread.add(task, on_success=on_signed, on_error=on_signing_error)
        return True

    d = SignMessageDialog(
        tab.window,
        session.dapp_name,
        message,
        request.get("userPrompt", ""),
        address,
        on_approve,
    )
    if not session.has_pending_sign_request(sequence):
        d.deleteLater()
        return
    tab._open_dialogs[request_key] = d
    result = d.exec_()
    # Cancel, disconnect and a completed approval unregister the dialog.
    registered = tab._open_dialogs.pop(request_key, None) is d
    d.deleteLater()
    if not registered:
        return
    if result != QDialog.Accepted and _reply_error(session, sequence, "User rejected"):
        show_outcome(_("Sign request rejected"))


def _reply_error(session, sequence, reason):
    try:
        return session.send_sign_reply(
            sequence, message_signing.build_error(sequence, reason)
        )
    except Exception:
        return False
