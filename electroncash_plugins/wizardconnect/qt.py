# WizardConnect Electron Cash Plugin — Qt GUI
# Plugin class with hooks + WizardConnectTab per wallet window.

import traceback
from functools import partial
from pathlib import Path
from typing import Optional
from weakref import WeakKeyDictionary, ref

from PyQt5.QtCore import pyqtSignal, pyqtSlot, QObject, Qt, QRect, QTimer
from PyQt5.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from electroncash.i18n import _
from electroncash.plugins import BasePlugin, hook
from electroncash.util import PrintError
from electroncash.wallet import Multisig_Wallet

from electroncash_gui.qt.transaction_dialog import show_transaction
from electroncash_gui.qt.util import ColorScheme

from . import protocol
from . import session_storage
from . import sign_message_ui
from . import sign_transaction_ui
from . import tx_bridge
from .dapp_icons import IconFetcher, decode_data_uri, decode_pixmap
from .message_signing import display_line
from .proxy import configured_proxy

# Accent colors derived from the WC logo
_BLUE = "#4361EE"
_BLUE_HOVER = "#3651D4"
_BLUE_PRESSED = "#2D45B8"


class Plugin(BasePlugin):
    def __init__(self, parent, config, name):
        BasePlugin.__init__(self, parent, config, name)
        self.windows = {}  # window -> WizardConnectTab
        self.initted = False
        self.wc_pixmap = None

    @hook
    def init_qt(self, gui):
        if self.initted:
            return
        self.gui = gui
        self.initted = True
        self.wc_pixmap = QPixmap()
        logo = (Path(__file__).parent / "WC.png").read_bytes()
        self.wc_pixmap.loadFromData(logo)
        for window in gui.windows:
            self.on_new_window(window)

    @hook
    def on_new_window(self, window):
        try:
            window.wallet  # noqa: verify wallet exists
        except AttributeError:
            self.print_error(f"window {window} has no wallet")
            return
        tab = WizardConnectTab(window, self)
        window.tabs.addTab(tab, QIcon(self.wc_pixmap), _("WizardConnect"))
        self.windows[window] = tab
        # Restoring can process Qt events; approval hooks must already see the tab.
        tab._restore_sessions()

    @hook
    def on_close_window(self, window):
        tab = self.windows.pop(window, None)
        if tab:
            tab.close_all()
            idx = window.tabs.indexOf(tab)
            if idx >= 0:
                window.tabs.removeTab(idx)
            tab.deleteLater()

    @hook
    def transaction_dialog(self, d):
        request_key = getattr(d.tx, "ephemeral", {}).get("wizardconnect")
        if not request_key:
            return
        for tab in self.windows.values():
            entry = tab._pending_sign_requests.pop(request_key, None)
            if entry:
                sign_transaction_ui.configure_dialog(d, tab, request_key, *entry)
                return

    def on_close(self):
        for window, tab in list(self.windows.items()):
            tab.close_all()
            idx = window.tabs.indexOf(tab)
            if idx >= 0:
                window.tabs.removeTab(idx)
            tab.deleteLater()
        self.windows.clear()
        self.initted = False
        super().on_close()

    def is_available(self):
        return True


class SessionSignals(QObject):
    """Qt signals for cross-thread communication from relay thread to UI."""

    message_received = pyqtSignal(str, dict)  # (connection_id, msg_dict)
    status_changed = pyqtSignal(str, str)  # (connection_id, status)
    sign_request = pyqtSignal(str, dict)  # (connection_id, request_dict)
    sign_message_request = pyqtSignal(str, dict)  # (connection_id, request_dict)
    sign_cancelled = pyqtSignal(
        str, object
    )  # (connection_id, sequence) — object to handle large ints
    remote_disconnect = pyqtSignal(str)  # (connection_id,)
    sign_outcomes_changed = pyqtSignal(str)


def _dapp_color(name: str) -> QColor:
    """Deterministic hue from a dapp name, for the initial-letter circle."""
    h = 0
    for c in name:
        h = (h * 31 + ord(c)) & 0xFFFFFFFF
    return QColor.fromHsv(h % 360, 130, 190)


class PairedIconWidget(QWidget):
    """Two overlapping circular icons (LP-pair style): WC logo + dapp initial.

    The WC logo sits in front (left) and the dapp's initial-letter circle
    peeks out behind it (right), similar to how DEXs show liquidity pairs.
    """

    SIZE = 36
    OVERLAP = 10
    RADIUS = 8  # corner radius — matches the WC logo's rounded square

    def __init__(self, wc_pixmap: QPixmap, dapp_name: str = "", parent=None):
        super().__init__(parent)
        self._wc = wc_pixmap
        self._dapp_pm = None  # optional actual dapp icon
        self._name = dapp_name or "?"
        self._initial = self._name[0].upper()
        self._color = _dapp_color(self._name)
        self.setFixedSize(self.SIZE * 2 - self.OVERLAP, self.SIZE)

    def set_dapp_pixmap(self, pm: Optional[QPixmap]):
        """Set the icon, or restore the initial-letter fallback."""
        self._dapp_pm = pm
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        s = self.SIZE
        r = self.RADIUS
        border = QColor("#444") if ColorScheme.dark_scheme else QColor("#FFF")

        # 1) Dapp rounded square — right side, drawn first so it sits behind
        xd = s - self.OVERLAP
        if self._dapp_pm:
            # Real icon — clip to rounded rect
            clip_d = QPainterPath()
            clip_d.addRoundedRect(float(xd), 0.0, float(s), float(s), r, r)
            p.setClipPath(clip_d)
            p.drawPixmap(xd, 0, s, s, self._dapp_pm)
            p.setClipping(False)
        else:
            # Fallback — colored square with initial letter
            p.setBrush(self._color)
            p.setPen(QPen(border, 2))
            p.drawRoundedRect(xd, 0, s, s, r, r)

            p.setPen(QColor("#FFF"))
            f = p.font()
            f.setPixelSize(s // 2)
            f.setBold(True)
            p.setFont(f)
            p.drawText(QRect(xd, 0, s, s), Qt.AlignCenter, self._initial)

        # Dapp border
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(border, 2))
        p.drawRoundedRect(xd, 0, s, s, r, r)

        # 2) WC logo — left side, clipped to a rounded square, drawn on top
        clip = QPainterPath()
        clip.addRoundedRect(0.0, 0.0, float(s), float(s), r, r)
        p.setClipPath(clip)
        p.drawPixmap(0, 0, s, s, self._wc)
        p.setClipping(False)

        # Border ring so it visually "lifts" above the dapp square
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(border, 2))
        p.drawRoundedRect(0, 0, s, s, r, r)

        p.end()


class ConnectionCard(QFrame):
    """Styled card representing a single WizardConnect session."""

    disconnect_clicked = pyqtSignal(str)  # connection_id

    def __init__(self, session, wc_pixmap: QPixmap, parent=None):
        super().__init__(parent)
        self.connection_id = session.connection_id
        self.setFrameShape(QFrame.NoFrame)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(14)

        dapp = display_line(session.dapp_name, 64) or _("Unnamed dapp")

        # Paired icon
        self._paired = PairedIconWidget(wc_pixmap, dapp)
        lay.addWidget(self._paired)

        # Info column
        info = QVBoxLayout()
        info.setSpacing(2)

        self._name_label = QLabel(dapp)
        self._name_label.setTextFormat(Qt.PlainText)
        nf = self._name_label.font()
        nf.setPointSize(nf.pointSize() + 1)
        nf.setBold(True)
        self._name_label.setFont(nf)
        info.addWidget(self._name_label)

        self._status_label = QLabel()
        self._set_status(session.state)
        info.addWidget(self._status_label)

        lay.addLayout(info, 1)

        # Disconnect button
        self._btn = QPushButton(_("Disconnect"))
        self._btn.setFixedWidth(90)
        self._btn.setCursor(Qt.PointingHandCursor)
        self._btn.clicked.connect(
            lambda: self.disconnect_clicked.emit(self.connection_id)
        )
        lay.addWidget(self._btn)

        self._apply_theme()

    def _set_status(self, state):
        if state in ("active", "waiting_dapp"):
            color, text = "#2ECC71", _("Connected")
        elif state in ("init", "connecting"):
            color, text = "#F39C12", _("Connecting...")
        else:
            color, text = "#E74C3C", _("Disconnected")
        self._status_label.setText(
            f'<span style="color:{color};">\u25cf</span> '
            f'<span style="color:gray;">{text}</span>'
        )

    def set_dapp_pixmap(self, pm: Optional[QPixmap]):
        self._paired.set_dapp_pixmap(pm)

    def update_session(self, session):
        dapp = display_line(session.dapp_name, 64) or _("Unnamed dapp")
        self._name_label.setText(dapp)
        self._set_status(session.state)

    def _apply_theme(self):
        dark = ColorScheme.dark_scheme
        bg = "#2D2D2D" if dark else "#FFFFFF"
        bd = "#404040" if dark else "#E0E0E0"
        bbg = "#404040" if dark else "#F5F5F5"
        bhv = "#505050" if dark else "#EAEAEA"
        btx = "#CCC" if dark else "#666"

        self.setStyleSheet(
            f"ConnectionCard {{"
            f"  background:{bg}; border:1px solid {bd}; border-radius:8px;"
            f"}}"
        )
        self._btn.setStyleSheet(
            f"QPushButton {{"
            f"  background:{bbg}; border:1px solid {bd}; border-radius:4px;"
            f"  padding:6px 0; color:{btx};"
            f"}}"
            f"QPushButton:hover {{ background:{bhv}; }}"
        )


class EmptyStateWidget(QWidget):
    """Placeholder shown when no connections exist."""

    def __init__(self, wc_pixmap: QPixmap, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignCenter)

        # Faded logo
        faded = QPixmap(wc_pixmap.size())
        faded.fill(Qt.transparent)
        pp = QPainter(faded)
        pp.setOpacity(0.25)
        pp.drawPixmap(0, 0, wc_pixmap)
        pp.end()

        icon_label = QLabel()
        icon_label.setPixmap(
            faded.scaled(72, 72, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        )
        icon_label.setAlignment(Qt.AlignCenter)
        lay.addWidget(icon_label)

        lay.addSpacing(8)

        title = QLabel(_("No active connections"))
        title.setAlignment(Qt.AlignCenter)
        tf = title.font()
        tf.setPointSize(tf.pointSize() + 2)
        title.setFont(tf)
        lay.addWidget(title)

        sub = QLabel(_("Scan a QR code or paste a wiz:// URI to connect to a dapp"))
        sub.setAlignment(Qt.AlignCenter)
        sub.setStyleSheet("color:gray;")
        lay.addWidget(sub)


class WizardConnectTab(QWidget, PrintError):
    """Per-wallet tab for managing WizardConnect sessions."""

    def __init__(self, window, plugin):
        QWidget.__init__(self)
        PrintError.__init__(self)
        self.window = window
        self.wallet = window.wallet
        self.plugin = plugin
        self.sessions = {}  # connection_id -> WizardConnectSession
        self._closed = False
        self._pending_sign_requests = {}  # request_key -> (session, sequence, request)
        self._open_dialogs = {}  # (connection_id, sequence) -> QDialog
        self._cards = {}  # connection_id -> ConnectionCard
        self._scan_dialog = None
        self._dapp_icons = WeakKeyDictionary()  # session -> pixmap or attempted (None)
        self._get_proxy = partial(configured_proxy, plugin.config)

        # The worker can finish after this tab is destroyed.
        self._icon_fetcher = IconFetcher(self._get_proxy)
        self._icon_fetcher.fetched.connect(self._on_icon_fetched)

        self.signals = SessionSignals()
        self.signals.message_received.connect(self._on_message)
        self.signals.status_changed.connect(self._on_status)
        self.signals.sign_request.connect(self._on_sign_request)
        self.signals.sign_message_request.connect(self._on_sign_message_request)
        self.signals.sign_cancelled.connect(self._on_sign_cancelled)
        self.signals.remote_disconnect.connect(self._on_remote_disconnect)
        self.signals.sign_outcomes_changed.connect(self._on_sign_outcomes_changed)
        self._save_outcomes_timer = QTimer(self)
        self._save_outcomes_timer.setSingleShot(True)
        self._save_outcomes_timer.setInterval(250)
        self._save_outcomes_timer.timeout.connect(self._save_uris)

        self._wc_pixmap = plugin.wc_pixmap
        self._setup_ui()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 12)
        root.setSpacing(14)

        # --- Header ---
        hdr = QHBoxLayout()
        hdr.setSpacing(10)

        logo = QLabel()
        logo.setPixmap(
            self._wc_pixmap.scaled(32, 32, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        )
        hdr.addWidget(logo)

        title_col = QVBoxLayout()
        title_col.setSpacing(0)
        title = QLabel(_("WizardConnect"))
        tf = title.font()
        tf.setPointSize(tf.pointSize() + 3)
        tf.setBold(True)
        title.setFont(tf)
        title_col.addWidget(title)
        hdr.addLayout(title_col, 1)
        root.addLayout(hdr)

        if isinstance(self.wallet, Multisig_Wallet):
            notice = QLabel(
                _(
                    "WizardConnect does not support multisig wallets. "
                    "Open a standard single-signature wallet to connect to a dapp."
                )
            )
            notice.setWordWrap(True)
            root.addWidget(notice)
            root.addStretch()
            return

        subtitle = QLabel(_("Connect your wallet to decentralized applications"))
        subtitle.setStyleSheet("color:gray;")
        title_col.addWidget(subtitle)

        # --- URI input bar ---
        uri_bar = QHBoxLayout()
        uri_bar.setSpacing(8)

        self.uri_input = QLineEdit()
        self.uri_input.setPlaceholderText(_("Paste wiz:// URI here..."))
        self.uri_input.setMinimumHeight(34)
        self.uri_input.returnPressed.connect(self._on_connect)
        uri_bar.addWidget(self.uri_input, 1)

        self.scan_btn = QPushButton(_("Scan QR"))
        self.scan_btn.setMinimumHeight(34)
        self.scan_btn.setCursor(Qt.PointingHandCursor)
        self.scan_btn.clicked.connect(self._on_scan_qr)
        uri_bar.addWidget(self.scan_btn)

        self.connect_btn = QPushButton(_("Connect"))
        self.connect_btn.setMinimumHeight(34)
        self.connect_btn.setCursor(Qt.PointingHandCursor)
        self.connect_btn.clicked.connect(self._on_connect)
        uri_bar.addWidget(self.connect_btn)

        root.addLayout(uri_bar)

        # --- Connection list / empty state ---
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)

        self._conn_widget = QWidget()
        self._conn_lay = QVBoxLayout(self._conn_widget)
        self._conn_lay.setContentsMargins(0, 0, 0, 0)
        self._conn_lay.setSpacing(8)
        self._conn_lay.addStretch()
        self._scroll.setWidget(self._conn_widget)

        self._empty = EmptyStateWidget(self._wc_pixmap)

        root.addWidget(self._empty, 1)
        root.addWidget(self._scroll, 1)
        self._scroll.hide()

        # --- Status bar ---
        self.status_label = QLabel("")
        self.status_label.setTextFormat(Qt.PlainText)
        self.status_label.setStyleSheet("color:gray;")
        root.addWidget(self.status_label)

        self._apply_theme()

    def _apply_theme(self):
        dark = ColorScheme.dark_scheme

        # URI input
        ibg = "#2D2D2D" if dark else "#FFF"
        ibd = "#404040" if dark else "#D0D0D0"
        itx = "#EEE" if dark else "#333"
        self.uri_input.setStyleSheet(
            f"QLineEdit {{"
            f"  background:{ibg}; border:1px solid {ibd}; border-radius:6px;"
            f"  padding:4px 12px; color:{itx};"
            f"}}"
            f"QLineEdit:focus {{ border-color:{_BLUE}; }}"
        )

        # Connect button — primary accent
        self.connect_btn.setStyleSheet(
            f"QPushButton {{"
            f"  background:{_BLUE}; border:none; border-radius:6px;"
            f"  padding:4px 20px; color:#FFF; font-weight:bold;"
            f"}}"
            f"QPushButton:hover {{ background:{_BLUE_HOVER}; }}"
            f"QPushButton:pressed {{ background:{_BLUE_PRESSED}; }}"
        )

        # Scan QR button — secondary / outline
        sbg = "#2D2D2D" if dark else "#FFF"
        sbd = "#404040" if dark else "#D0D0D0"
        stx = "#CCC" if dark else "#555"
        shv = "#383838" if dark else "#F0F0F0"
        self.scan_btn.setStyleSheet(
            f"QPushButton {{"
            f"  background:{sbg}; border:1px solid {sbd}; border-radius:6px;"
            f"  padding:4px 16px; color:{stx};"
            f"}}"
            f"QPushButton:hover {{ background:{shv}; }}"
        )

    def _update_visibility(self):
        has = bool(self.sessions)
        self._empty.setVisible(not has)
        self._scroll.setVisible(has)

    # --- QR scanning ---

    def _on_scan_qr(self):
        """Open QR camera dialog."""
        if (
            self._closed
            or self._scan_dialog
            or isinstance(self.wallet, Multisig_Wallet)
        ):
            return
        try:
            from .pairing_scanner import PairingScanner
        except ImportError:
            self.window.show_error(_("QR reader not available"))
            return

        try:
            # Electron Cash's top-level override can be a transient dialog.
            dialog = PairingScanner(parent=self.window)
        except RuntimeError as e:
            self.window.show_error(str(e))
            return

        self._scan_dialog = dialog
        dialog.qr_finished.connect(dialog.deleteLater)
        dialog.qr_finished.connect(self._on_scan_finished)
        try:
            dialog.start_scan(self.plugin.config.get_video_device())
        except RuntimeError as e:
            self._close_scan_dialog()
            self.window.show_error(str(e))

    @pyqtSlot(bool, str, object)
    def _on_scan_finished(self, success, error, result):
        if self.sender() is not self._scan_dialog:
            return
        self._scan_dialog = None
        if not success:
            if error:
                self.window.show_error(error)
            return
        uri = result.strip() if result else ""
        if uri.lower().startswith("wiz://"):
            self.uri_input.setText(uri)
            self._on_connect()
        else:
            self.window.show_error(_("Not a WizardConnect URI"))

    def _close_scan_dialog(self):
        dialog, self._scan_dialog = self._scan_dialog, None
        if dialog is not None:
            dialog.stop_scan()

    # --- Connection management ---

    def _connect_uri(
        self, uri: str, relay_privkey=None, advertised_xpubs=None, sign_outcomes=None
    ):
        """Connect to a dapp URI. Returns True on success."""
        if isinstance(self.wallet, Multisig_Wallet):
            return False
        restoring = relay_privkey is not None
        if any(s.uri.lower() == uri.lower() for s in self.sessions.values()):
            if not restoring:
                self.window.show_error(_("Already connected to this dapp"))
            return False
        try:
            if relay_privkey is None:
                advertised_xpubs = protocol.get_wallet_xpubs(self.wallet)
            session = protocol.WizardConnectSession(
                uri=uri,
                wallet=self.wallet,
                on_message=self._relay_on_message,
                on_status=self._relay_on_status,
                on_sign_request=self._relay_on_sign_request,
                on_sign_message_request=self._relay_on_sign_message_request,
                on_sign_cancel=self._relay_on_sign_cancel,
                on_disconnect=self._relay_on_disconnect,
                relay_privkey=relay_privkey,
                advertised_xpubs=advertised_xpubs,
                sign_outcomes=sign_outcomes,
                on_sign_outcomes_changed=self._relay_on_sign_outcomes_changed,
                get_proxy=self._get_proxy,
            )
            if not restoring and not self._confirm_pairing(session):
                return False
            if self._closed:
                return False
            if not session.try_claim_pairing():
                self.status_label.setText(
                    _(
                        "Pairing already in use. Close the other copy and reopen this wallet."
                    )
                )
                return False
            if not restoring:
                try:
                    session_storage.save_new_session(self.wallet.storage, session)
                except session_storage.PairingAlreadySaved:
                    session.shutdown_silently()
                    self.window.show_error(
                        _(
                            "This link already has a saved pairing. Reopen the wallet "
                            "to reconnect or create a new pairing link in the dapp."
                        )
                    )
                    return False
                except Exception as e:
                    session.shutdown_silently()
                    self._show_storage_error(e)
                    return False
            self.sessions[session.connection_id] = session
            try:
                session.start()
            except Exception:
                session.shutdown_silently()
                self._add_connection_card(session)
                message = _(
                    "Pairing was saved, but could not start. Reopen the wallet "
                    "to retry or use Disconnect to forget it."
                )
                if restoring:
                    self.status_label.setText(message)
                else:
                    self.window.show_error(message)
                return False
            self._add_connection_card(session)
            return True
        except Exception:
            self.print_error("could not open WizardConnect pairing")
            if not restoring:
                self.window.show_error(_("Could not open this WizardConnect pairing"))
            return False

    def _confirm_pairing(self, session):
        message = _(
            "This dapp can see your wallet’s balances and transactions, even after you "
            "disconnect. It can’t spend your funds without your approval."
        )
        message += "\n\n" + _(
            "Pairing details will be saved in this wallet file to reconnect automatically."
        )
        return self.window.question(message, title=_("Connect this dapp?"))

    def _on_connect(self):
        if isinstance(self.wallet, Multisig_Wallet):
            return
        uri = self.uri_input.text().strip()
        if not uri:
            return
        if self._connect_uri(uri):
            self.uri_input.clear()
            self.status_label.setText(_("Connecting..."))

    def _on_disconnect(self, connection_id: str):
        session = self.sessions.get(connection_id)
        if session:
            self._close_sign_dialogs(connection_id)
            session.stop(reject_pending=True)
            self._finish_disconnect(connection_id, session)

    def _finish_disconnect(self, connection_id, session):
        icon = self._dapp_icons.pop(session, None)
        if not self._save_uris(forget_uri=session.uri, report_failure=True):
            card = self._cards.get(connection_id)
            if card:
                if icon is not None:
                    card.set_dapp_pixmap(None)
                card.update_session(session)
            return False
        self.sessions.pop(connection_id)
        card = self._cards.pop(connection_id, None)
        if card:
            card.deleteLater()
        self._update_visibility()
        return True

    def _save_uris(self, forget_uri=None, report_failure=False):
        try:
            session_storage.save_sessions(
                self.wallet.storage,
                self.sessions.values() if forget_uri is None else (),
                forget_uri=forget_uri,
            )
            return True
        except Exception as e:
            self.print_error(f"could not save sessions: {e}")
            if report_failure:
                self._show_storage_error(e, forgetting=forget_uri is not None)
            return False

    def _show_storage_error(self, error, *, forgetting=False):
        if forgetting:
            message = _("Connection closed, but could not forget the saved pairing: ")
            recovery = "\n\n" + _(
                "Fix the wallet file write error and click Disconnect again."
            )
        else:
            message = _("Could not save WizardConnect sessions: ")
            recovery = ""
        self.window.show_error(message + display_line(str(error)) + recovery)

    def _restore_sessions(self):
        # Skip legacy pairing migration too; it derives and stores xpubs.
        if isinstance(self.wallet, Multisig_Wallet):
            return
        error = session_storage.restore_sessions(
            self.wallet.storage, self.wallet, self._connect_uri, self.print_error
        )
        if error is not None:
            self._show_storage_error(error)

    # --- Relay thread callbacks (called from relay thread) ---

    def _relay_on_message(self, session, msg_dict):
        """Called from relay thread."""
        self.signals.message_received.emit(session.connection_id, msg_dict)

    def _relay_on_status(self, session, status):
        """Called from relay thread."""
        self.signals.status_changed.emit(session.connection_id, status)

    def _relay_on_sign_request(self, session, request):
        """Called from relay thread."""
        self.signals.sign_request.emit(session.connection_id, request)

    def _relay_on_sign_message_request(self, session, request):
        """Called from relay thread."""
        self.signals.sign_message_request.emit(session.connection_id, request)

    def _relay_on_sign_cancel(self, session, sequence):
        """Called from relay thread."""
        self.signals.sign_cancelled.emit(session.connection_id, sequence)

    def _relay_on_sign_outcomes_changed(self, session):
        self.signals.sign_outcomes_changed.emit(session.connection_id)

    def _relay_on_disconnect(self, session):
        """Called from relay thread."""
        self.signals.remote_disconnect.emit(session.connection_id)

    # --- Qt slot handlers (main thread) ---

    def _on_sign_outcomes_changed(self, connection_id):
        if connection_id in self.sessions and not self._save_outcomes_timer.isActive():
            self._save_outcomes_timer.start()

    def _on_message(self, connection_id: str, msg_dict: dict):
        if msg_dict.get("action") != "dapp_ready":
            return
        session = self.sessions.get(connection_id)
        if session is None or session.retired:
            return
        # Dapp name just arrived — rebuild cards so the paired icon updates
        self._refresh_connections()
        self._load_dapp_icon(connection_id, session.dapp_icon)

    def _on_status(self, connection_id: str, status: str):
        session = self.sessions.get(connection_id)
        if not session:
            return
        card = self._cards.get(connection_id)
        if card:
            card.update_session(session)
        if status == "connected":
            self.status_label.setText(_("Connected to relay"))
        elif status == "reconnecting":
            self.status_label.setText(_("Reconnecting..."))
        elif status == "disconnected":
            self.status_label.setText(_("Disconnected"))

    def _on_sign_cancelled(self, connection_id: str, sequence: int):
        request_key = (connection_id, sequence)
        dialog = self._open_dialogs.pop(request_key, None)
        if dialog:
            dialog.reject()
            self.status_label.setText(_("Sign request cancelled by dapp"))

    def _on_remote_disconnect(self, connection_id: str):
        session = self.sessions.get(connection_id)
        if session:
            self._close_sign_dialogs(connection_id)
            if self._finish_disconnect(connection_id, session):
                self.status_label.setText(_("Dapp disconnected"))

    def _close_sign_dialogs(self, connection_id: str):
        """Close any open sign dialogs for a connection."""
        to_remove = [k for k in self._open_dialogs if k[0] == connection_id]
        for k in to_remove:
            dialog = self._open_dialogs.pop(k, None)
            if dialog:
                dialog.reject()

    def _on_sign_request(self, connection_id: str, request: dict):
        """Build the transaction and open Electron Cash's approval dialog."""
        sequence = request["sequence"]
        session = self.sessions.get(connection_id)
        if session is None or session.retired:
            return
        if not session.has_pending_sign_request(sequence):
            return

        try:
            tx = tx_bridge.build_ec_tx(request, self.wallet)
        except Exception as e:
            traceback.print_exc()
            session.send_sign_reply(
                sequence,
                protocol.build_sign_error(sequence, "transaction parsing failed"),
            )
            self.window.show_error(
                _("WizardConnect: failed to parse transaction: ") + display_line(str(e))
            )
            return

        # Tag the tx with a simple key so our transaction_dialog hook can
        # identify it. Don't store session/thread objects in ephemeral because
        # TxDialog does deepcopy(tx) which can't pickle locks.
        if not session.has_pending_sign_request(sequence):
            return
        request_key = (connection_id, sequence)
        tx.ephemeral["wizardconnect"] = request_key
        self._pending_sign_requests[request_key] = (session, sequence, request)

        d = show_transaction(tx, self.window)
        # Bring the dialog to the front, even if EC is in the background
        d.raise_()
        d.activateWindow()

    def _on_sign_message_request(self, connection_id: str, request: dict):
        sign_message_ui.handle_request(self, connection_id, request)

    # --- Dapp icon loading ---

    def _load_dapp_icon(self, connection_id: str, icon_str: str):
        """Try to load a dapp icon from a data URI or HTTPS URL."""
        session = self.sessions.get(connection_id)
        if (
            session is None
            or session.retired
            or session in self._dapp_icons
            or not isinstance(icon_str, str)
        ):
            return
        if icon_str.startswith("data:"):
            self._dapp_icons[session] = None
            self._on_icon_fetched(ref(session), decode_data_uri(icon_str))
        elif icon_str.startswith("https://") and self._icon_fetcher.fetch(
            ref(session), icon_str
        ):
            self._dapp_icons[session] = None

    def _on_icon_fetched(self, session_ref, raw_data):
        """Apply a result only to the exact session that requested it."""
        session = session_ref()
        if session is None or session.retired:
            return
        connection_id = session.connection_id
        if self.sessions.get(connection_id) is not session:
            return
        pm = decode_pixmap(raw_data)
        if pm.isNull():
            return
        self._dapp_icons[session] = pm
        card = self._cards.get(connection_id)
        if card:
            card.set_dapp_pixmap(pm)

    # --- Card management ---

    def _add_connection_card(self, session):
        card = ConnectionCard(session, self._wc_pixmap)
        card.disconnect_clicked.connect(self._on_disconnect)
        self._cards[session.connection_id] = card
        # Insert before the trailing stretch
        idx = self._conn_lay.count() - 1
        self._conn_lay.insertWidget(idx, card)
        self._update_visibility()

    def _refresh_connections(self):
        """Rebuild all connection cards (e.g. after dapp name update)."""
        for card in self._cards.values():
            card.deleteLater()
        self._cards.clear()
        for session in self.sessions.values():
            self._add_connection_card(session)
            pm = self._dapp_icons.get(session)
            if pm:
                self._cards[session.connection_id].set_dapp_pixmap(pm)

    def close_all(self):
        """Silently stop all relay threads on plugin/window close.

        Does NOT send disconnect to the dapp — this preserves the session
        so it can be restored on next startup via mutual-discovery handshake.
        """
        self._closed = True
        self._close_scan_dialog()
        self._save_outcomes_timer.stop()
        for connection_id, session in self.sessions.items():
            self._close_sign_dialogs(connection_id)
            session.shutdown_silently()
        if self.sessions:
            self._save_uris(report_failure=True)
        self.sessions.clear()
        self._dapp_icons.clear()
