#!/usr/bin/env python3
#
# Electron Cash - a lightweight Bitcoin Cash client
# CashFusion - an advanced coin anonymizer
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
"""Qt UI widgets for CashTokenFusion settings and coin status labels."""

import html
import threading
import weakref

from PyQt5.QtCore import QEvent, Qt, QTimer, pyqtSignal
from PyQt5.QtGui import QBrush
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMenu, QMessageBox, QPushButton, QSizePolicy, QSpinBox, QTreeWidget, QTreeWidgetItem, QVBoxLayout)

from electroncash.i18n import _, ngettext
from electroncash_gui.qt.util import ColorScheme
from electroncash_gui.qt.utils import PortValidator

from . import token_client
from . import token_protocol as tt
from . import token_wallet

REFRESH_MS = 2000

short_category = token_client.short_category
format_token_name = token_client.format_token_name


def fusion_asset(plugin, fusion):
    """Return (display_text, tooltip) for a Fusion or TokenFusion row in FusionsWindow."""
    category = getattr(fusion, 'category', None)
    if category is None:
        return _('BCH'), _('BCH')
    hex_id = token_wallet.category_hex(category)
    name = token_client.resolve_token_name(plugin, getattr(fusion, 'target_wallet', None), category)
    tooltip = f'{name}\n{hex_id}' if name != short_category(hex_id) else hex_id
    return name, tooltip


def _push_button(label, slot, tooltip=None, enabled=True):
    btn = QPushButton(label)
    btn.setDefault(False)
    btn.setAutoDefault(False)
    if tooltip:
        btn.setToolTip(tooltip)
    btn.setEnabled(enabled)
    btn.clicked.connect(slot)
    return btn


def open_prepare_dialog(plugin, wallet, window, plan, *, parent=None):
    """Prompt to review `plan`, build the unsigned self-send tx, and open Transaction preview."""
    if plan is None or window is None or not hasattr(window, 'show_transaction'):
        return None
    box = QMessageBox(parent or window)
    box.setWindowTitle(_("Prepare Coins for CashTokenFusion"))
    box.setIcon(QMessageBox.Question)
    box.setText(plan.title)
    box.setInformativeText(plan.summary + '\n\n' + _("Nothing is signed or broadcast automatically; click Review Transaction to inspect inputs, outputs, and fees."))
    btn_review = box.addButton(_("Review Transaction..."), QMessageBox.AcceptRole)
    box.addButton(_("Not Now"), QMessageBox.RejectRole)
    box.setDefaultButton(btn_review)
    box.exec_()
    if box.clickedButton() is not btn_review:
        return None
    try:
        tx = token_wallet.build_coin_preparation_tx(wallet, plugin.config, plan)
    except Exception as e:
        QMessageBox.warning(parent or window, _("Prepare Coins for CashTokenFusion"), str(e))
        return None
    dlg = window.show_transaction(tx, tx_desc=plan.title)
    if dlg is not None:
        try:
            dlg.raise_()
            dlg.activateWindow()
        except Exception:
            pass
    return dlg


def token_autofuse_tooltip():
    return _("Automatically fuse the selected CashToken categories in the background.\n"
             "NFTs, frozen coins, and token identity outputs created in this wallet are skipped.")


def token_coin_status(plugin, wallet, coin):
    """Return (label, icon_kind, tooltip) for a CashToken row in the Coins tab."""
    token_data = coin.get('token_data')
    if token_data is not None and token_data.has_nft():
        return _("CashToken NFT"), False, _("NFTs cannot be fused.")
    depth = token_wallet.get_fuse_depth(wallet)
    if plugin.is_fuz_coin(wallet, coin, require_depth=depth - 1):
        return _("Fused"), True, ""
    if depth > 1 and plugin.is_fuz_coin(wallet, coin):
        count = plugin.get_coin_fuz_count(wallet, coin, require_depth=depth - 1)
        return _("Partial {count}/{total}").format(count=count, total=depth), 'partial', ""
    rem_tip = (_("Unfused sub-quantum remainder from a CashTokenFusion round.")
               if token_wallet.is_remainder(wallet, coin) else "")
    return _("Unfused"), False, rem_tip


class RefreshingBox(QGroupBox):
    _tiers_updated = pyqtSignal()

    def __init__(self, title, parent):
        super().__init__(title, parent)
        self.timer = QTimer(self)
        self.timer.setSingleShot(False)
        self.timer.timeout.connect(self.refresh)
        self._tiers_updated.connect(self._on_tiers_updated)

    def _on_tiers_updated(self):
        self.refresh()

    def _emit_tiers_updated_cb(self):
        ref = weakref.ref(self)

        def cb():
            obj = ref()
            if obj is not None:
                try:
                    obj._tiers_updated.emit()
                except RuntimeError:
                    pass
        return cb

    def _should_auto_query(self):
        return False

    def request_server_tiers(self, force=False):
        if self.token_fusing.fetch_server_tiers(force=force, on_done=self._emit_tiers_updated_cb()):
            self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        if event.isAccepted():
            self.refresh()
            self.timer.start(REFRESH_MS)
            if self._should_auto_query():
                self.request_server_tiers(force=False)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()


class TokenServerBox(RefreshingBox):

    def __init__(self, plugin, parent=None):
        super().__init__(_("CashTokenFusion server"), parent)
        self.plugin = plugin
        self.token_fusing = plugin.token_fusing
        layout = QVBoxLayout(self)
        grid = QGridLayout()
        layout.addLayout(grid)
        grid.addWidget(QLabel(_("Server")), 0, 0)
        hbox = QHBoxLayout()
        grid.addLayout(hbox, 0, 1)
        self._presets = []
        self.combo_host = QComboBox()
        self.combo_host.setEditable(True)
        self.combo_host.setInsertPolicy(QComboBox.NoInsert)
        self.combo_host.setCompleter(None)
        self.combo_host.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.combo_host.setMinimumContentsLength(20)
        self.combo_host.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.combo_host.setToolTip(_("CashTokenFusion server for fusing fungible CashTokens.\n"
                                     "Plain BCH is fused on the CashFusion server above."))
        self.combo_host.activated.connect(self._on_preset_activated)
        self.le_host = self.combo_host.lineEdit()
        self.le_host.setPlaceholderText(_("none"))
        self.le_host.editingFinished.connect(self._on_server_editing_finished)
        self.le_host.returnPressed.connect(self._on_server_return_pressed)
        self.le_host.textEdited.connect(self._update_check_enabled)
        hbox.addWidget(self.combo_host, 1)
        hbox.addWidget(QLabel(_("P:")))
        self.le_port = QLineEdit()
        self.le_port.setFixedWidth(56)
        self.le_port.setValidator(PortValidator(self.le_port))
        self.le_port.editingFinished.connect(self._on_server_editing_finished)
        self.le_port.returnPressed.connect(self._on_server_return_pressed)
        self.le_port.textEdited.connect(self._update_check_enabled)
        hbox.addWidget(self.le_port)
        self.cb_ssl = QCheckBox(_('SSL'))
        self.cb_ssl.clicked.connect(self._on_ssl_clicked)
        self.cb_ssl.installEventFilter(self)
        hbox.addWidget(self.cb_ssl)
        self.btn_check = _push_button(
            _("Check"), self._on_check_clicked,
            _("Query this CashTokenFusion server for supported token categories"))
        hbox.addWidget(self.btn_check)
        self.btn_default = _push_button(
            _("Default"), self.reset_to_default,
            _("Restore the default CashTokenFusion server"))
        hbox.addWidget(self.btn_default)
        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.RichText)
        grid.addWidget(self.status_label, 1, 0, 1, 2)
        self._sync_presets()

    def _preset_label(self, server):
        host, port, ssl = server
        parts = [str(port)]
        if ssl:
            parts.append(_('ssl'))
        return f'{host} ({", ".join(parts)})'

    def _sync_presets(self):
        presets = token_wallet.server_list()
        if presets == self._presets:
            return
        self._presets = list(presets)
        self.combo_host.blockSignals(True)
        try:
            self.combo_host.clear()
            self.combo_host.addItems([self._preset_label(s) for s in self._presets])
        finally:
            self.combo_host.blockSignals(False)

    def _should_auto_query(self):
        server = self.token_fusing.get_server()
        if server is None:
            return False
        if self.token_fusing.live_server() is not None:
            return True
        with self.plugin.lock:
            return bool(self.token_fusing.autofusing_wallets)

    def update_server(self):
        self._sync_presets()
        current = self.token_fusing.get_server()
        host, port, ssl = current or ('', '', False)
        try:
            index = self._presets.index(current)
        except ValueError:
            index = -1
        self.combo_host.blockSignals(True)
        try:
            self.combo_host.setCurrentIndex(index)
            self.combo_host.setEditText(host)
        finally:
            self.combo_host.blockSignals(False)
        self.le_port.setText(str(port))
        self.cb_ssl.setChecked(ssl)
        self.refresh()

    def _on_preset_activated(self, index):
        if 0 <= index < len(self._presets):
            host, port, ssl = self._presets[index]
            self.token_fusing.set_server(host, port, ssl)
            self.update_server()
            self.request_server_tiers(force=False)

    def reset_to_default(self):
        self.token_fusing.reset_server()
        self.update_server()
        if self._should_auto_query():
            self.request_server_tiers(force=True)

    def _on_check_clicked(self):
        if not self._has_valid_endpoint_inputs():
            self._update_check_enabled()
            return
        self.user_changed_server()
        self.request_server_tiers(force=True)

    def _on_ssl_clicked(self, *args):
        self.user_changed_server()
        if self._has_valid_endpoint_inputs() and self._should_auto_query():
            self.request_server_tiers(force=False)

    def _has_valid_endpoint_inputs(self):
        host = self.le_host.text().strip()
        try:
            port = int(self.le_port.text())
        except ValueError:
            port = 0
        return bool(host) and 0 < port < 65536

    def _update_check_enabled(self, *_args):
        state, _tiers, _err = self.token_fusing.server_tiers_info()
        self.btn_check.setEnabled(state != 'loading' and self._has_valid_endpoint_inputs())

    def eventFilter(self, obj, event):
        if obj is self.cb_ssl and event.type() == QEvent.FocusOut:
            self._on_server_editing_finished()
        return super().eventFilter(obj, event)

    def _on_server_return_pressed(self):
        old = self.token_fusing.get_server()
        self.user_changed_server()
        new = self.token_fusing.get_server()
        if self._has_valid_endpoint_inputs() and new is not None and (new != old or self._should_auto_query()):
            self.request_server_tiers(force=False)

    def _on_server_editing_finished(self):
        focused = QApplication.focusWidget()
        if focused in (self.combo_host, self.le_host, self.le_port, self.cb_ssl):
            # User is still moving between the host, port, and SSL controls; do not commit
            # a half-edited endpoint to config where autofusion could connect to it.
            self._update_check_enabled()
            return
        old = self.token_fusing.get_server()
        self.user_changed_server()
        new = self.token_fusing.get_server()
        if self._has_valid_endpoint_inputs() and new is not None and (new != old or self._should_auto_query()):
            self.request_server_tiers(force=False)

    def hideEvent(self, event):
        if not event.spontaneous():
            self.user_changed_server()
        super().hideEvent(event)

    def user_changed_server(self, *args):
        host = self.le_host.text().strip()
        if not host:
            self.token_fusing.set_server('', 0, self.cb_ssl.isChecked())
            self.refresh()
            return
        try:
            port = int(self.le_port.text())
        except ValueError:
            port = 0
        if not 0 < port < 65536:
            # Preserve the existing configured server when a nonempty hostname has an incomplete/invalid port.
            self.refresh()
            return
        self.token_fusing.set_server(host, port, self.cb_ssl.isChecked())
        self.refresh()

    def status_text(self):
        lines = []
        current = self.token_fusing.get_server()
        if current is None:
            lines.append(html.escape(_("No CashTokenFusion server is set.")))
        else:
            good, (title, text) = self.token_fusing.server_status
            if not good:
                lines.append('<b>%s:</b> <font color="%s"><i>%s</i></font>'
                             % (html.escape(title), ColorScheme.RED.get_html(), html.escape(text)))
            state, tiers, err = self.token_fusing.server_tiers_info()
            if state == 'ok':
                wildcard = tiers.get(tt.WILDCARD_HEX)
                explicit = {h: ts for h, ts in tiers.items() if h != tt.WILDCARD_HEX}
                if wildcard:
                    quanta_text = ngettext("{n} quantum", "{n} quanta", len(wildcard)).format(n=len(wildcard))
                    if explicit:
                        cats_text = ngettext("{n} custom category", "{n} custom categories",
                                             len(explicit)).format(n=len(explicit))
                        lines.append(html.escape(
                            _("Server supports any token category ({quanta}; {cats}).").format(
                                quanta=quanta_text, cats=cats_text)))
                    else:
                        lines.append(html.escape(
                            _("Server supports any token category ({quanta}).").format(quanta=quanta_text)))
                elif explicit:
                    n_cats = len(explicit)
                    n_quanta = sum(len(ts) for ts in explicit.values())
                    cats_text = ngettext("{n} token category", "{n} token categories", n_cats).format(n=n_cats)
                    quanta_text = ngettext("{n} quantum", "{n} quanta", n_quanta).format(n=n_quanta)
                    lines.append(html.escape(_("Server supports {cats} ({quanta}).").format(
                        cats=cats_text, quanta=quanta_text)))
                else:
                    lines.append(html.escape(_("Server supports no token categories.")))
            elif state == 'loading':
                lines.append(html.escape(_("Checking supported token categories...")))
            elif state == 'error' and good and err:
                lines.append('<font color="%s"><i>%s</i></font>'
                             % (ColorScheme.GRAY.get_html(),
                                html.escape(_("Could not fetch token list: {error}").format(error=err))))
        server = self.token_fusing.live_server()
        if server is not None:
            pools = token_wallet.waiting_at(server)
            waiting = token_wallet.waiting_clients_count(server)
            lines.append(html.escape(
                ngettext("Running a CashTokenFusion server on port {port}: {waiting} waiting in {pools} pool.",
                         "Running a CashTokenFusion server on port {port}: {waiting} waiting in {pools} pools.",
                         len(pools)).format(port=server.port, waiting=waiting, pools=len(pools))))
        return '<br>'.join(lines)

    def refresh(self):
        default = token_wallet.default_server()
        self.btn_default.setVisible(default is not None)
        if default is not None:
            self.btn_default.setEnabled(self.token_fusing.get_server() != default)
        state, _tiers, _err = self.token_fusing.server_tiers_info()
        self.btn_check.setEnabled(state != 'loading' and self._has_valid_endpoint_inputs())
        text = self.status_text()
        self.status_label.setText(text)
        self.status_label.setHidden(not text)


class TokenWalletBox(RefreshingBox):
    _meta_fetch_item = pyqtSignal(int, str, object, int, int)
    _meta_fetch_done = pyqtSignal(int)

    def __init__(self, plugin, wallet, token_meta=None, on_state_changed=None, parent=None, window=None):
        super().__init__("", parent)
        self.plugin = plugin
        self.token_fusing = plugin.token_fusing
        self.wallet = wallet
        self.token_meta = token_meta
        self.on_state_changed = on_state_changed
        win = window if window is not None else (wallet.weak_window() if getattr(wallet, 'weak_window', None) else None)
        self._weak_window = weakref.ref(win) if win is not None else None
        self._meta_signal_connected = False
        self._edit_meta_dialog = None
        self._meta_fetch_id = 0
        self._meta_fetch_cancel = None
        self._meta_fetch_progress = None
        self._meta_fetch_item.connect(self._on_meta_fetch_item)
        self._meta_fetch_done.connect(self._on_meta_fetch_done)
        self.overview = {}
        self.chosen = set()
        self._session_categories = set()
        self._category_error = ''
        self._discovery_error = ''
        self._discovery_error_server = None
        self._discovery_error_seq = None
        self._manual_refresh = False
        layout = QVBoxLayout(self)
        self.setFlat(True)
        self.setStyleSheet("QGroupBox { border: 0; margin-top: 0; padding-top: 0; }")
        layout.setContentsMargins(0, 0, 0, 0)
        top_row = QHBoxLayout()
        self.btn_fetch_meta = _push_button(_("Fetch metadata"), self._on_fetch_meta_clicked, enabled=False)
        top_row.addWidget(self.btn_fetch_meta)
        top_row.addStretch(1)
        depth_label = QLabel(_("Fusion rounds:"))
        depth_tip = _("Number of CashTokenFusion rounds a fungible token coin must complete before it is "
                      "considered fused.")
        depth_label.setToolTip(depth_tip)
        top_row.addWidget(depth_label)
        self.spin_depth = QSpinBox()
        self.spin_depth.setRange(1, token_wallet.MAX_FUSE_DEPTH)
        self.spin_depth.setValue(token_wallet.get_fuse_depth(wallet))
        self.spin_depth.setToolTip(depth_tip)
        self.spin_depth.valueChanged.connect(self._on_depth_changed)
        top_row.addWidget(self.spin_depth)
        layout.addLayout(top_row)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([_("Token"), _("Amount"), _("To fuse"), _("Server")])
        self.tree.setRootIsDecorated(False)
        self.tree.setMinimumHeight(140)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._create_context_menu)
        self.tree.itemSelectionChanged.connect(self._update_metadata_button)
        header = self.tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for column in (1, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)
        self.tree.itemChanged.connect(self.item_changed)
        layout.addWidget(self.tree, 1)

        controls = QHBoxLayout()
        self.le_category = QLineEdit()
        self.le_category.setPlaceholderText(_("Category ID (hex)"))
        self.le_category.setMinimumWidth(140)
        self.le_category.setToolTip(_("Paste a 64-character hex CashToken category ID to add and select it for fusing."))
        self.le_category.returnPressed.connect(self.add_category)
        self.le_category.textChanged.connect(self._on_category_text_changed)
        controls.addWidget(self.le_category, 1)
        self.btn_add_category = _push_button(_("Add"), self.add_category, enabled=False)
        controls.addWidget(self.btn_add_category)
        self.btn_select_all = _push_button(
            _("All"), self.select_all_categories, _("Select all listed token categories"))
        controls.addWidget(self.btn_select_all)
        self.btn_select_none = _push_button(
            _("None"), self.select_no_categories, _("Deselect all token categories"))
        controls.addWidget(self.btn_select_none)
        self.btn_refresh = _push_button(
            _("Refresh"), self.refresh_server_tiers,
            _("Query the CashTokenFusion server for supported token categories"))
        controls.addWidget(self.btn_refresh)
        layout.addLayout(controls)

        prep_row = QHBoxLayout()
        self.chk_auto_prepare = QCheckBox(_("Allow auto-preparing incompatible coins"))
        self.chk_auto_prepare.setChecked(token_wallet.get_auto_prepare(wallet))
        self.chk_auto_prepare.setToolTip(
            _("When checked, automatically opens the Transaction review dialog when incompatible coins block fusing "
              "(default off: manual Prepare coins... only). Nothing is ever signed or broadcast automatically."))
        self.chk_auto_prepare.toggled.connect(self._on_auto_prepare_toggled)
        prep_row.addWidget(self.chk_auto_prepare)
        prep_row.addStretch(1)
        self.btn_prepare = _push_button(_("Prepare coins..."), self._on_prepare_clicked, enabled=False)
        prep_row.addWidget(self.btn_prepare)
        layout.addLayout(prep_row)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.PlainText)
        layout.addWidget(self.status_label)

    def _window(self):
        win = self._weak_window() if self._weak_window is not None else None
        if win is None and getattr(self.wallet, 'weak_window', None):
            win = self.wallet.weak_window()
        return win

    def _metadata_signal(self):
        win = self._window()
        gui_obj = getattr(win, 'gui_object', None)
        return getattr(gui_obj, 'token_metadata_updated_signal', None)

    def _on_token_metadata_updated(self, _token_id_hex=''):
        self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        if event.isAccepted() and not self._meta_signal_connected:
            sig = self._metadata_signal()
            if sig is not None:
                sig.connect(self._on_token_metadata_updated)
                self._meta_signal_connected = True

    def hideEvent(self, event):
        if self._meta_signal_connected:
            sig = self._metadata_signal()
            if sig is not None:
                try:
                    sig.disconnect(self._on_token_metadata_updated)
                except (TypeError, RuntimeError):
                    pass
            self._meta_signal_connected = False
        self._close_edit_meta_dialog()
        self.cancel_metadata_fetch()
        super().hideEvent(event)

    def _close_edit_meta_dialog(self):
        dlg = self._edit_meta_dialog
        self._edit_meta_dialog = None
        if dlg is not None:
            try:
                dlg.close()
                dlg.setParent(None)
            except RuntimeError:
                pass

    def _open_category_properties(self, hex_id):
        win = self._window()
        if win is None:
            return
        from electroncash_gui.qt.main_window import ElectrumWindow
        if isinstance(win, ElectrumWindow):
            from electroncash_gui.qt.token_meta_edit import TokenMetaEditorForm
            self._close_edit_meta_dialog()
            dlg = TokenMetaEditorForm(self.window(), hex_id, flags=Qt.Dialog, window=win)
            dlg.setWindowModality(Qt.WindowModal)
            self._edit_meta_dialog = dlg
            dlg.show()
            dlg.raise_()
            dlg.activateWindow()
        elif hasattr(win, 'show_edit_token_metadata_dialog'):
            win.show_edit_token_metadata_dialog(hex_id)

    def _can_fetch_metadata(self):
        win = self._window()
        return self.token_meta is not None and win is not None and getattr(win, 'network', None) is not None

    def _has_token_metadata(self, hex_id):
        meta = self.token_meta
        if meta is None:
            return False
        get_name = getattr(meta, 'get_token_display_name', None)
        get_sym = getattr(meta, 'get_token_ticker_symbol', None)
        get_desc = getattr(meta, 'get_token_description', None)
        get_dec = getattr(meta, 'get_token_decimals', None)
        return bool((get_name and get_name(hex_id))
                    or (get_sym and get_sym(hex_id))
                    or (get_desc and get_desc(hex_id))
                    or (get_dec and get_dec(hex_id) is not None))

    def _missing_metadata_rows(self, rows=None):
        if self.token_meta is None:
            return []
        if rows is None:
            rows = self.rows()
        return [hex_id for hex_id in rows if not self._has_token_metadata(hex_id)]

    def _selected_category(self):
        item = self.tree.currentItem()
        return item.data(0, Qt.UserRole) if item is not None else None

    def _update_metadata_button(self, rows=None):
        if self._meta_fetch_progress is not None:
            done, total = self._meta_fetch_progress
            label = (_("Cancel fetch ({done}/{total})").format(done=min(done + 1, total), total=total)
                     if total > 1 else _("Cancel fetch"))
            self.btn_fetch_meta.setText(label)
            self.btn_fetch_meta.setEnabled(True)
            self.btn_fetch_meta.setToolTip(_("Abort downloading token BCMR metadata."))
            return
        self.btn_fetch_meta.setText(_("Fetch metadata"))
        can_fetch = self._can_fetch_metadata()
        missing = self._missing_metadata_rows(rows) if can_fetch else []
        selected = self._selected_category() if can_fetch else None
        self.btn_fetch_meta.setEnabled(bool(missing or selected))
        if missing:
            self.btn_fetch_meta.setToolTip(
                ngettext("Download BCMR metadata for {n} token category without local metadata.\n"
                         "Right-click any row to fetch or edit one category.",
                         "Download BCMR metadata for {n} token categories without local metadata.\n"
                         "Right-click any row to fetch or edit one category.",
                         len(missing)).format(n=len(missing)))
        elif selected:
            self.btn_fetch_meta.setToolTip(
                _("Re-download BCMR metadata for the selected token category.\n"
                  "Right-click any row to fetch or edit its properties."))
        else:
            self.btn_fetch_meta.setToolTip(
                _("Download BCMR names, decimals, and icons for listed token categories.\n"
                  "Right-click any row to fetch or edit one category."))

    def _on_fetch_meta_clicked(self):
        if self._meta_fetch_cancel is not None:
            self.cancel_metadata_fetch()
            return
        self.fetch_missing_metadata()

    def cancel_metadata_fetch(self):
        ev = self._meta_fetch_cancel
        if ev is not None:
            ev.set()
        self._meta_fetch_cancel = None
        self._meta_fetch_progress = None
        self._meta_fetch_id += 1
        self._update_metadata_button()

    def _apply_downloaded_metadata(self, hex_id, md):
        meta = self.token_meta
        if meta is None or md is None:
            return False
        if md.name:
            meta.set_token_display_name(hex_id, md.name)
        if md.symbol:
            meta.set_token_ticker_symbol(hex_id, md.symbol)
        if md.description:
            meta.set_token_description(hex_id, md.description)
        if md.icon and hasattr(meta, 'convert_downloaded_icon') and hasattr(meta, 'set_icon'):
            icon = meta.convert_downloaded_icon(md.icon, md.icon_ext)
            if icon is not None:
                meta.set_icon(hex_id, icon)
        meta.set_token_decimals(hex_id, md.decimals)
        if hasattr(meta, 'save'):
            meta.save()
        win = self._window()
        if win is not None and hasattr(win, 'update_tabs'):
            win.update_tabs()
        sig = self._metadata_signal()
        if sig is not None:
            try:
                sig.emit(hex_id)
            except RuntimeError:
                pass
        return True

    def _on_meta_fetch_item(self, fetch_id, hex_id, md, done, total):
        if fetch_id != self._meta_fetch_id:
            return
        self._meta_fetch_progress = (done, total)
        self._apply_downloaded_metadata(hex_id, md)
        self.refresh()

    def _on_meta_fetch_done(self, fetch_id):
        if fetch_id != self._meta_fetch_id:
            return
        self._meta_fetch_cancel = None
        self._meta_fetch_progress = None
        self.refresh()

    def fetch_category_metadata(self, hex_ids):
        hex_ids = list(hex_ids)
        win = self._window()
        if not hex_ids or self.token_meta is None or win is None or getattr(win, 'network', None) is None:
            return
        self.cancel_metadata_fetch()
        fetch_id = self._meta_fetch_id
        cancel_ev = threading.Event()
        self._meta_fetch_cancel = cancel_ev
        self._meta_fetch_progress = (0, len(hex_ids))
        self._update_metadata_button()
        ref = weakref.ref(self)
        wallet = self.wallet

        def worker():
            from electroncash.token_meta import try_to_download_metadata
            total = len(hex_ids)
            for idx, hex_id in enumerate(hex_ids, 1):
                if cancel_ev.is_set():
                    break
                try:
                    md = try_to_download_metadata(wallet, hex_id, timeout=15)
                except Exception:
                    md = None
                if cancel_ev.is_set():
                    break
                obj = ref()
                if obj is None:
                    return
                try:
                    obj._meta_fetch_item.emit(fetch_id, hex_id, md, idx, total)
                except RuntimeError:
                    return
            if not cancel_ev.is_set():
                obj = ref()
                if obj is not None:
                    try:
                        obj._meta_fetch_done.emit(fetch_id)
                    except RuntimeError:
                        pass

        threading.Thread(target=worker, name='CashTokenFusion-FetchMeta', daemon=True).start()

    def fetch_missing_metadata(self):
        missing = self._missing_metadata_rows()
        if missing:
            self.fetch_category_metadata(missing)
            return
        selected = self._selected_category()
        if selected:
            self.fetch_category_metadata([selected])

    def _copy_category_id(self, hex_id):
        win = self._window()
        if win is not None and hasattr(win, 'copy_to_clipboard'):
            win.copy_to_clipboard(hex_id)
        else:
            QApplication.clipboard().setText(hex_id)

    def _build_context_menu(self, hex_id):
        win = self._window()
        menu = QMenu(self)
        if win is not None and hasattr(win, 'show_edit_token_metadata_dialog'):
            icon = (self.token_meta.get_icon(hex_id)
                    if self.token_meta is not None and hasattr(self.token_meta, 'get_icon') else None)
            if icon is not None:
                menu.addAction(icon, _("Category Properties") + "...",
                               lambda: self._open_category_properties(hex_id))
            else:
                menu.addAction(_("Category Properties") + "...",
                               lambda: self._open_category_properties(hex_id))
        if self._can_fetch_metadata():
            menu.addAction(_("Fetch Category Metadata"),
                           lambda: self.fetch_category_metadata([hex_id]))
        if menu.actions():
            menu.addSeparator()
        menu.addAction(_("Copy Category ID"), lambda: self._copy_category_id(hex_id))
        return menu

    def _create_context_menu(self, position):
        item = self.tree.itemAt(position)
        if item is None:
            return
        hex_id = item.data(0, Qt.UserRole)
        if not hex_id:
            return
        menu = self._build_context_menu(hex_id)
        menu.exec_(self.tree.viewport().mapToGlobal(position))

    def _should_auto_query(self):
        if self.token_fusing.get_server() is None:
            return False
        state, _tiers, _err = self.token_fusing.server_tiers_info()
        return state in ('stale', 'loading')

    def refresh_server_tiers(self):
        self._category_error = ''
        self._discovery_error = ''
        self._discovery_error_server = self.token_fusing.get_server()
        self._discovery_error_seq = None
        self._manual_refresh = True
        self.request_server_tiers(force=True)
        self.sync_status()

    def _discovery_snapshot(self):
        if hasattr(self.token_fusing, 'server_discovery_snapshot'):
            return self.token_fusing.server_discovery_snapshot()
        current = self.token_fusing.get_server()
        state, tiers, err = self.token_fusing.server_tiers_info()
        pub_seq = (self.token_fusing.server_tiers_published_seq()
                   if hasattr(self.token_fusing, 'server_tiers_published_seq') else None)
        good, status_pair = self.token_fusing.server_status
        return current, pub_seq, state, tiers, err, pub_seq if state == 'error' else None, good, status_pair

    def _sync_discovery_error(self, snap=None):
        if not self._discovery_error:
            return
        if snap is None:
            snap = self._discovery_snapshot()
        current, pub_seq, state, _tiers, err, err_pub_seq, good, _srv_st = snap
        if (state in ('ok', 'loading', 'none', 'stale')
                or current != self._discovery_error_server
                or not good
                or (err_pub_seq is not None and err_pub_seq != pub_seq)):
            self._discovery_error = ''
            self._discovery_error_server = None
            self._discovery_error_seq = None
            return
        if pub_seq != self._discovery_error_seq:
            if state == 'error' and err and good and (err_pub_seq is None or err_pub_seq == pub_seq):
                self._discovery_error = _("Could not fetch token list: {error}").format(error=err)
                self._discovery_error_seq = pub_seq
            else:
                self._discovery_error = ''
                self._discovery_error_server = None
                self._discovery_error_seq = None

    def _on_tiers_updated(self):
        snap = self._discovery_snapshot()
        current, pub_seq, state, _tiers, err, err_pub_seq, good, _srv_st = snap
        self._sync_discovery_error(snap=snap)
        if self._manual_refresh:
            if state == 'error' and err and good and (err_pub_seq is None or err_pub_seq == pub_seq):
                self._discovery_error = _("Could not fetch token list: {error}").format(error=err)
                self._discovery_error_server = current
                self._discovery_error_seq = pub_seq
            elif state != 'loading':
                self._discovery_error = ''
                self._discovery_error_server = None
                self._discovery_error_seq = None
            if state != 'loading':
                self._manual_refresh = False
        self.refresh()

    def _server_cell(self, hex_id, state, server_tiers, err):
        if state == 'ok':
            tiers = server_tiers.get(hex_id)
            if tiers:
                quanta = ', '.join(self.token_amount(hex_id, t.quantum) for t in tiers)
                return _("Supported"), _("Supported by server\nQuanta: {quanta}").format(quanta=quanta), 'supported'
            wildcard = server_tiers.get(tt.WILDCARD_HEX)
            if wildcard:
                quanta = ', '.join(self.token_amount(hex_id, t.quantum) for t in wildcard)
                return (_("Supported"),
                        _("Supported by server (any category)\nQuanta: {quanta}").format(quanta=quanta), 'supported')
            return _("Unsupported"), _("Not supported by the configured CashTokenFusion server."), 'muted'
        if state == 'loading':
            return _("Checking..."), _("Querying CashTokenFusion server for supported categories..."), 'muted'
        if state == 'error' and err:
            return '-', _("Could not fetch token list: {error}").format(error=err), 'muted'
        return '-', '', 'muted'

    def token_name(self, hex_id):
        return format_token_name(hex_id, self.token_meta)

    def token_amount(self, hex_id, amount):
        return self.token_meta.format_amount(hex_id, amount) if self.token_meta is not None else str(amount)

    def rows(self):
        return [self.tree.topLevelItem(i).data(0, Qt.UserRole) for i in range(self.tree.topLevelItemCount())]

    def _on_category_text_changed(self, text):
        self.btn_add_category.setEnabled(bool(text.strip()))
        if self._category_error:
            self._category_error = ''
            self.sync_status()

    def _update_selection_buttons(self, rows):
        self.btn_select_all.setEnabled(bool(rows) and any(h not in self.chosen for h in rows))
        self.btn_select_none.setEnabled(bool(self.chosen))

    def _on_depth_changed(self, value):
        token_wallet.set_fuse_depth(self.wallet, value)
        self.refresh()
        if hasattr(self.plugin, 'update_coins_ui'):
            self.plugin.update_coins_ui(self.wallet)

    def _on_auto_prepare_toggled(self, checked):
        token_wallet.set_auto_prepare(self.wallet, checked)
        if checked:
            self.token_fusing._prompted_prep_sig.pop(self.wallet, None)

    def _update_prepare_controls(self):
        self.chk_auto_prepare.blockSignals(True)
        self.chk_auto_prepare.setChecked(token_wallet.get_auto_prepare(self.wallet))
        self.chk_auto_prepare.blockSignals(False)
        win = self._window()
        plan = self.token_fusing.plan_coin_preparation(self.wallet, include_optional=True) if (win and hasattr(win, 'show_transaction')) else None
        self.btn_prepare.setEnabled(plan is not None)
        self.btn_prepare.setToolTip(plan.summary if plan is not None else _("No coin preparation is needed right now."))

    def _on_prepare_clicked(self):
        win = self._window()
        plan = self.token_fusing.plan_coin_preparation(self.wallet, include_optional=True)
        if not (plan and win):
            return self._update_prepare_controls()
        dlg = open_prepare_dialog(self.plugin, self.wallet, win, plan, parent=self.window())
        if dlg is not None and hasattr(self.plugin, '_token_prep_dialogs'):
            self.plugin._token_prep_dialogs[self.wallet] = dlg

    def sync_status(self):
        self.spin_depth.blockSignals(True)
        self.spin_depth.setValue(token_wallet.get_fuse_depth(self.wallet))
        self.spin_depth.blockSignals(False)
        self._update_prepare_controls()
        self.status_label.setText(self.status_text())
        scheme = ColorScheme.RED if (self._category_error or self._discovery_error) else ColorScheme.DEFAULT
        self.status_label.setStyleSheet(scheme.as_stylesheet())

    def refresh(self):
        self.overview = self.token_fusing.token_overview(self.wallet)
        self.chosen = set(token_wallet.get_categories(self.wallet))
        self._session_categories |= self.chosen
        snap = self._discovery_snapshot()
        current, _pub_seq, state, server_tiers, err, _err_pub_seq, _good, _srv_st = snap
        self._sync_discovery_error(snap=snap)
        self.btn_refresh.setEnabled(state not in ('none', 'loading'))
        all_cats = set(self.overview) | self._session_categories | (set(server_tiers) - {tt.WILDCARD_HEX})
        has_wildcard = state == 'ok' and tt.WILDCARD_HEX in server_tiers
        rows = sorted(all_cats, key=lambda hex_id: (
            not (state == 'ok' and (has_wildcard or hex_id in server_tiers)),
            hex_id not in self.overview and hex_id not in self.chosen,
            not self._has_token_metadata(hex_id),
            self.token_name(hex_id).lower(),
            hex_id,
        ))
        muted_brush = QBrush(ColorScheme.GRAY.as_color())
        supported_brush = QBrush(ColorScheme.GREEN.as_color())
        self.tree.blockSignals(True)
        try:
            if rows != self.rows():
                self.tree.clear()
                for hex_id in rows:
                    item = QTreeWidgetItem()
                    item.setData(0, Qt.UserRole, hex_id)
                    item.setToolTip(0, hex_id)
                    for column in (1, 2):
                        item.setTextAlignment(column, Qt.AlignRight | Qt.AlignVCenter)
                    item.setTextAlignment(3, Qt.AlignCenter)
                    self.tree.addTopLevelItem(item)
            for i, hex_id in enumerate(rows):
                item = self.tree.topLevelItem(i)
                row = self.overview.get(hex_id, token_wallet.TokenBalance())
                if row.count:
                    to_fuse = ngettext("{unfused} of {coins} coin", "{unfused} of {coins} coins",
                                       row.count).format(unfused=len(row.unfused), coins=row.count)
                else:
                    to_fuse = _("0 coins")
                srv_text, srv_tip, srv_style = self._server_cell(hex_id, state, server_tiers, err)
                for column, text in enumerate((self.token_name(hex_id), self.token_amount(hex_id, row.amount),
                                               to_fuse, srv_text)):
                    item.setText(column, text)
                if self.token_meta is not None and hasattr(self.token_meta, 'get_icon'):
                    icon = self.token_meta.get_icon(hex_id)
                    if icon is not None:
                        item.setIcon(0, icon)
                item.setToolTip(3, srv_tip)
                item.setForeground(3, supported_brush if srv_style == 'supported' else muted_brush)
                item.setCheckState(0, Qt.Checked if hex_id in self.chosen else Qt.Unchecked)
        finally:
            self.tree.blockSignals(False)
        self._update_selection_buttons(rows)
        self._update_metadata_button(rows)
        self.sync_status()
        if self.on_state_changed is not None:
            self.on_state_changed()

    def status_text(self):
        if self._category_error:
            return self._category_error
        snap = self._discovery_snapshot()
        self._sync_discovery_error(snap=snap)
        if self._discovery_error:
            return self._discovery_error
        server = snap[0]
        if server is None:
            return _("No CashTokenFusion server is set. Configure one under Tools > Network > CashFusion.")
        fusions = self.token_fusing.live_fusions(self.wallet)
        if fusions:
            status = ' - '.join(part for part in fusions[0].status if part)
            return _("Fusing {token}: {status}").format(
                token=self.token_name(token_wallet.category_hex(fusions[0].category)), status=status)
        good, (title, text) = snap[6], snap[7]
        if not good:
            return '%s: %s' % (title, text)
        if not self.token_fusing.is_autofusing(self.wallet):
            return _("CashTokenFusion auto-fusion is paused.")
        selected = {h: row for h, row in self.overview.items() if h in self.chosen}
        to_fuse = {h: row.unfused for h, row in selected.items() if row.unfused}
        if not to_fuse:
            if any(row.blocked for row in selected.values()):
                reasons = set().union(*(row.blocked_reasons for row in selected.values()))
                has_coloc, has_unconf = 'colocated' in reasons, 'unconfirmed_colocated' in reasons
                has_same = bool(reasons & {'mixed_depth', 'frozen_same_category'})
                if has_unconf and not (has_coloc or has_same):
                    return _("A token address has an unconfirmed co-located coin. Wait for 1 confirmation, or use Prepare coins to move the token to a fresh address.")
                if has_same and not (has_coloc or has_unconf):
                    return _("Token addresses are blocked by mixed fusion depths or a frozen coin of the same category. Same-category fungible coins on one address cannot be split; unfreeze, lower fusion rounds, or use Prepare coins.")
                if (has_coloc or has_unconf) and not has_same:
                    return _("Token addresses are blocked by co-located coins. Freeze unwanted dust, NFTs or other categories, or use Prepare coins to move the token to a fresh address.")
                return _("Token addresses are blocked by co-located coins and mixed depths or frozen same-category coins. Freeze unwanted coins, unfreeze conflicts, or use Prepare coins.")
            return _("Nothing to fuse: no selected token category has a confirmed unfused coin.")
        state, server_tiers, tier_err = self.token_fusing.server_tiers_info()
        if state == 'ok' and tt.WILDCARD_HEX not in server_tiers:
            to_fuse = {h: coins for h, coins in to_fuse.items() if h in server_tiers}
            if not to_fuse:
                return _("Selected token categories are not supported by the configured CashTokenFusion server.")
        buckets = self.token_fusing.bch_buckets(self.wallet)
        bch_ops = token_wallet.outpoints(c for _, cs in buckets for c in cs)
        viable = {}
        funding_cached = {}
        cached_reasons = set()
        reason_cat = {}
        for h, coins in to_fuse.items():
            coloc_ops = token_wallet.outpoints(
                token_wallet.colocated_bch_coins(self.wallet, {c['address'] for c in coins}))
            cached_reason = self.token_fusing.nothing_fits_reason(
                self.wallet, h, token_wallet.outpoints(coins), bch_ops=bch_ops | coloc_ops)
            if cached_reason is None:
                viable[h] = coins
            else:
                cached_reasons.add(cached_reason)
                reason_cat.setdefault((0, cached_reason), h)
                if cached_reason == 'need_bch':
                    funding_cached[h] = coins

        def _render_diag(req_depth, reason):
            hex_id = reason_cat.get((req_depth, reason))
            if reason in ('no_plan', 'no_quantum', 'need_bch', 'too_many_token_coins', 'dusted') and hex_id in to_fuse:
                _st_d, cat_t_d, cat_mc_d, cat_sp_d = self.token_fusing.server_category_planning(hex_id, with_params=True)
                _k, detail = self.token_fusing.diagnose_category_issue(
                    self.wallet, hex_id, to_fuse[hex_id], buckets=buckets, token_tiers=cat_t_d,
                    max_components=cat_mc_d, server_params=cat_sp_d, reason=reason, req_depth=req_depth)
                if detail:
                    return detail
            if reason == 'no_plan':
                return _("Selected token and BCH coins do not fit any CashTokenFusion output plan offered by the "
                         "server (try a different BCH coin size or use Prepare coins).")
            if reason == 'too_many_token_coins':
                return _("A token address holds more than {max_inputs} fungible token coins of this category; "
                         "consolidate or move them to separate addresses before fusing.").format(
                    max_inputs=tt.MAX_OWN_TOKEN_INPUTS)
            if reason == 'no_quantum':
                return _("Remaining coins do not fit any CashTokenFusion quantum offered by the server (too small, "
                         "too large, or unsupported category).")
            if reason == 'inconclusive':
                return _("Waiting for a compatible funded token combination.")
            if reason == 'need_unlinked_bch':
                return _("Waiting for independent BCH from a separate transaction (to avoid linking fused token and "
                         "BCH outputs from the same fusion round).")
            if reason == 'colocated_depth':
                return ngettext(
                    "An eligible token address also holds co-located BCH with fewer than {depth} fusion round; "
                    "freeze that co-located BCH coin or move the tokens to continue multi-round CashTokenFusion.",
                    "An eligible token address also holds co-located BCH with fewer than {depth} fusion rounds; "
                    "freeze that co-located BCH coin or move the tokens to continue multi-round CashTokenFusion.",
                    req_depth,
                ).format(depth=req_depth)
            if reason == 'dusted':
                return _("Token addresses have too many co-located BCH dust coins to fuse. Freeze unwanted dust coins "
                         "on those addresses to continue fusing.")
            if req_depth > 0:
                return ngettext(
                    "Waiting for fused BCH (at least {depth} fusion round) to continue multi-round "
                    "CashTokenFusion.",
                    "Waiting for fused BCH (at least {depth} fusion rounds) to continue multi-round "
                    "CashTokenFusion.",
                    req_depth,
                ).format(depth=req_depth)
            return (_("Not enough confirmed BCH to fund a CashTokenFusion round (need {most} sats from 1 funding "
                      "address, or down to {least} sats across up to {coins} distinct external funding addresses, "
                      "at most {coins} BCH coins total).")
                    .format(coins=token_wallet.MAX_BCH_COINS, most=token_wallet.bch_needed(1),
                            least=token_wallet.BCH_AT_LEAST))

        reason_rank = {
            'need_unlinked_bch': 0,
            'need_bch': 1,
            'colocated_depth': 2,
            'dusted': 3,
            'no_plan': 4,
            'too_many_token_coins': 5,
        }

        def _eval_funding_cached():
            diags = []
            saw_inconclusive = False
            saw_no_quantum = False
            for h, coins in funding_cached.items():
                _st_c, cat_tiers, cat_max_comp, cat_srv_params = self.token_fusing.server_category_planning(
                    h, with_params=True)
                _cf, req_depth, reason = self.token_fusing.bch_funding_status(
                    self.wallet, coins, buckets=buckets, token_tiers=cat_tiers,
                    max_components=cat_max_comp, server_params=cat_srv_params)
                reason_cat.setdefault((req_depth, reason), h)
                if reason in reason_rank:
                    diags.append((req_depth, reason))
                elif reason == 'inconclusive':
                    saw_inconclusive = True
                elif reason == 'no_quantum':
                    saw_no_quantum = True
            if diags:
                return min(diags, key=lambda d: (d[0], reason_rank[d[1]]))
            if saw_inconclusive:
                return 0, 'inconclusive'
            if saw_no_quantum:
                return 0, 'no_quantum'
            return 0, 'need_bch'

        def _cached_fallback_message():
            if funding_cached:
                return _render_diag(*_eval_funding_cached())
            for r in ('no_plan', 'too_many_token_coins'):
                if r in cached_reasons:
                    return _render_diag(0, r)
            return _render_diag(0, 'no_quantum')

        if not viable:
            return _cached_fallback_message()
        # Evaluate tier eligibility, capacity, funding, and deterministic output-plan feasibility
        # jointly per viable supported category so an ineligible token address, impossible plan, or
        # inconclusive pruned bound never falsely reports Ready.
        any_can_fund = False
        any_verified_can_fund = False
        unverified_state = None
        any_inconclusive = False
        no_quantum_count = 0
        cat_diags = []
        for h, coins in viable.items():
            st_c, cat_tiers, cat_max_comp, cat_srv_params = self.token_fusing.server_category_planning(
                h, with_params=True)
            can_fund, req_depth, reason = self.token_fusing.bch_funding_status(
                self.wallet, coins, buckets=buckets, token_tiers=cat_tiers,
                max_components=cat_max_comp, server_params=cat_srv_params)
            if can_fund:
                any_can_fund = True
                if st_c == 'ok':
                    any_verified_can_fund = True
                    break
                if unverified_state is None:
                    unverified_state = st_c
                continue
            reason_cat.setdefault((req_depth, reason), h)
            if reason == 'inconclusive':
                any_inconclusive = True
                continue
            if reason == 'no_quantum':
                no_quantum_count += 1
                continue
            cat_diags.append((req_depth, reason))
        if not any_can_fund:
            if any_inconclusive:
                return _render_diag(0, 'inconclusive')
            if no_quantum_count == len(viable):
                return _cached_fallback_message()
            if not cat_diags and funding_cached:
                return _render_diag(*_eval_funding_cached())
            if cat_diags:
                best_depth, best_reason = min(cat_diags, key=lambda d: (d[0], reason_rank.get(d[1], 5)))
                return _render_diag(best_depth, best_reason)
            return _render_diag(0, 'need_bch')
        if any_verified_can_fund:
            return _("Ready: next CashTokenFusion round will start automatically.")
        eff_state = unverified_state or state
        if eff_state == 'error':
            if not tier_err:
                _st2, _t2, tier_err = self.token_fusing.server_tiers_info()
            return (_("Server tier check failed: {err}").format(err=tier_err)
                    if tier_err else _("Server tier check failed."))
        if eff_state == 'loading':
            return _("Checking CashTokenFusion server tiers...")
        return _("Pending CashTokenFusion server tier check; next round will start automatically once verified.")

    def add_category(self):
        raw = self.le_category.text().strip()
        if not raw:
            return
        try:
            cat = token_wallet.category_bytes(raw)
            if tt.is_wildcard_category(cat):
                self._category_error = _("Wildcard category cannot be selected directly.")
                self.sync_status()
                return
            hex_id = token_wallet.category_hex(cat)
        except ValueError:
            self._category_error = _("Category ID must be 64 hexadecimal characters.")
            self.sync_status()
            return
        self._category_error = ''
        self.le_category.clear()
        self._session_categories.add(hex_id)
        chosen = set(token_wallet.get_categories(self.wallet))
        if hex_id not in chosen:
            chosen.add(hex_id)
            self.token_fusing.set_categories(self.wallet, chosen)
        self.refresh()
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            if item.data(0, Qt.UserRole) == hex_id:
                self.tree.setCurrentItem(item)
                self.tree.scrollToItem(item)
                break

    def select_all_categories(self):
        self._category_error = ''
        self.token_fusing.set_categories(self.wallet, set(self.chosen) | set(self.rows()))
        self.refresh()

    def select_no_categories(self):
        self._category_error = ''
        self.token_fusing.set_categories(self.wallet, ())
        self.refresh()

    def item_changed(self, item, column):
        self._category_error = ''
        ticked = [self.tree.topLevelItem(i).data(0, Qt.UserRole) for i in range(self.tree.topLevelItemCount())
                  if self.tree.topLevelItem(i).checkState(0) == Qt.Checked]
        self.token_fusing.set_categories(self.wallet, ticked)
        self.chosen = set(ticked)
        self._update_selection_buttons(self.rows())
        self.sync_status()
