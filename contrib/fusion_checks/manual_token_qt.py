#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Part of the Electron Cash SPV Wallet
# License: MIT
"""Offscreen Qt UI tests for token_qt.py and qt.py CashTokenFusion integration."""

import os
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock
import weakref

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

try:
    from PyQt5 import sip
    from PyQt5.QtCore import QEvent, Qt, QStringListModel, QTimer, pyqtSignal
    from PyQt5.QtTest import QTest
    from PyQt5.QtWidgets import (QApplication, QLineEdit, QMainWindow, QMenu, QPushButton,
                                 QTreeWidget, QTreeWidgetItem)
except ImportError as e:
    raise unittest.SkipTest('Qt unavailable: %s' % e)

APP = QApplication.instance() or QApplication([])

from electroncash import token as ec_token
from electroncash.address import Address
from electroncash.bitcoin import TYPE_ADDRESS
from electroncash.util import NotEnoughFunds
from electroncash_gui.qt.main_window import ElectrumWindow
from electroncash_gui.qt.token_meta import TokenMetaQt
from electroncash_gui.qt.token_send import SendTokenForm

from electroncash_plugins.fusion import qt as fusion_qt, token_qt
from electroncash_plugins.fusion import token_protocol as tt
from electroncash_plugins.fusion import token_wallet
from electroncash_plugins.fusion.comms import get_current_genesis_hash
from electroncash_plugins.fusion.conf import Conf
from electroncash_plugins.fusion.fusion import Fusion
from electroncash_plugins.fusion.token_client import TokenFusion
from electroncash_plugins.fusion.util import gen_keypair
from . import wallets as W
from .scripted import CATEGORY, OTHER_CATEGORY, Q, TOKEN_TIER_A, TOKEN_TIER_C, token_tier

HEX, OTHER_HEX = W.HEX, W.OTHER_HEX
SHORT, OTHER_SHORT = token_qt.short_category(HEX), token_qt.short_category(OTHER_HEX)


class CoinList(QTreeWidget):
    class DataRoles:
        frozen_flags = Qt.UserRole + 1

    def __init__(self, wallet):
        super().__init__()
        self.wallet = wallet
        self.setHeaderLabels(['Address', 'Amount'])

    def update_headers(self, labels):
        self.setColumnCount(len(labels))
        self.setHeaderLabels(labels)


class Window(QMainWindow):
    token_metadata_updated_signal = pyqtSignal(str)

    def __init__(self, wallet, remembered_password=None, token_meta=None):
        super().__init__()
        self.wallet = wallet
        self.gui_object = self
        self.network = None
        self.remembered = {wallet: remembered_password}
        self.token_meta = token_meta
        self.utxo_list = CoinList(wallet)
        wallet.weak_window = weakref.ref(self)

    def get_cached_password(self, wallet):
        return self.remembered.get(wallet)

    def cache_password(self, wallet, password):
        self.remembered[wallet] = password

    def top_level_window(self):
        return self

    def get_decimal_point(self):
        return 8

    def print_error(self, *args):
        pass


class TokenNames:
    def format_token_display_name(self, hex_id):
        return 'Zebra Coin (ZEB)' if hex_id == HEX else hex_id

    def format_amount(self, hex_id, amount):
        return '%d.%02d' % divmod(amount, 100) if hex_id == HEX else str(amount)


class QtCase(W.PluginCase):
    def setUp(self):
        super().setUp()
        self.plugin.active = True
        self.config.set_key(self.plugin.enabled_use_prefix + self.plugin.name, True)
        self.windows = []
        self.posted = []
        self.patch(fusion_qt, 'do_in_main_thread', lambda func, *args: self.posted.append((func, args)))
        self.unhandled = []
        self.patch(sys, 'excepthook', lambda *exc_info: self.unhandled.append(exc_info))
        self.addCleanup(lambda: self.assertEqual(self.unhandled, []))
        self.addCleanup(self.close_widgets)

    def new_plugin(self):
        return fusion_qt.Plugin(W.PluginManager(), self.config, 'fusion')

    def close_widgets(self):
        for w in list(self.plugin.widgets) + self.windows:
            if isinstance(w, fusion_qt.WalletSettingsDialog) and not hasattr(w.wallet, '_cashfusion_settings_window'):
                continue
            try:
                w.close()
                w.deleteLater()
            except RuntimeError:
                pass
        APP.processEvents()

    def shown(self, widget):
        self.windows.append(widget)
        widget.show()
        APP.processEvents()
        return widget

    def window(self, wallet, remembered_password=None, token_meta=None):
        win = Window(wallet, remembered_password, token_meta)
        self.windows.append(win)
        return win

    def drain_posted(self):
        for fn, args in list(self.posted):
            fn(*args)
        self.posted.clear()

    def with_password(self, wallet, password='right'):
        wallet.update_password(None, password, encrypt=False)

    def answer_password_dialogs(self, *answers):
        answers = list(answers)
        tries = [0]

        def answer():
            dialog = APP.activeModalWidget()
            if isinstance(dialog, fusion_qt.PasswordDialog) and answers:
                text = answers.pop(0)
                if text is None:
                    dialog.reject()
                else:
                    dialog.pwle.setText(text)
                    dialog.pw_entered()
            tries[0] += 1
            if answers and tries[0] < 500:
                QTimer.singleShot(10, answer)

        QTimer.singleShot(0, answer)
        return answers

    def wait_for(self, condition, what, seconds=10.0):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            QTest.qWait(10)

    def rows(self, box):
        items = [box.tree.topLevelItem(i) for i in range(box.tree.topLevelItemCount())]
        return [(it.checkState(0) == Qt.Checked, it.text(0), it.text(1), it.text(2)) for it in items]

    def spend_bch_coin(self, w, coin, dest_addr):
        c_in = dict(coin)
        w.add_input_info(c_in)
        tx_sp = w.make_unsigned_transaction([c_in], [(TYPE_ADDRESS, dest_addr, c_in['value'] - 500)],
                                            self.config, fixed_fee=lambda _sz: 500)
        w.sign_transaction(tx_sp, None)
        w.receive_tx_callback(tx_sp.txid(), tx_sp, 100)
        self.chain.history[c_in['address']].append((tx_sp.txid(), 100))
        self.chain.history[dest_addr].append((tx_sp.txid(), 100))
        w.receive_history_callback(c_in['address'], list(self.chain.history[c_in['address']]), {})
        w.receive_history_callback(dest_addr, list(self.chain.history[dest_addr]), {})

    def wallet_box_status(self, w, categories=(HEX,), tiers=None, params_key=None):
        self.plugin.add_wallet(w, None)
        token_wallet.set_categories(w, list(categories))
        self.token_fusing.enable_autofusing(w, None)
        if tiers is not None:
            self.token_fusing.update_server_tiers(
                self.token_fusing.get_server(), get_current_genesis_hash(), tiers, params_key=params_key,
            )
        box = token_qt.TokenWalletBox(self.plugin, w)
        try:
            box.refresh()
            return box.status_text()
        finally:
            box.close()


class TestServerAndWalletBoxes(QtCase):

    def test_server_box_editing_escaping_wildcard_and_discovery(self):
        self.patch(token_qt, 'REFRESH_MS', 20)
        self.patch(self.plugin, 'get_torport', lambda: None)
        self.patch(self.plugin, 'scan_torport', lambda: None)
        box = token_qt.TokenServerBox(self.plugin)
        self.windows.append(box)
        box.update_server()

        self.assertEqual((box.le_host.text(), box.le_port.text(), box.cb_ssl.isChecked()),
                         ('tokenfusion.pat.mn', '8789', True))
        self.assertFalse(box.btn_default.isEnabled())
        self.assertEqual([box.combo_host.itemText(i) for i in range(box.combo_host.count())],
                         ['tokenfusion.pat.mn (8789, ssl)', 'localhost (8788)'])

        probed = []
        orig_fetch = token_wallet.TokenFusing.fetch_server_tiers
        self.patch(token_wallet.TokenFusing, 'fetch_server_tiers',
                   lambda m, *a, **kw: probed.append((m.get_server(), kw.get('force'))) or orig_fetch(m, *a, **kw))
        box.combo_host.activated.emit(1)
        self.assertEqual(self.token_fusing.get_server(), token_wallet.LOCAL_SERVER)
        self.assertEqual((box.le_host.text(), box.le_port.text(), box.cb_ssl.isChecked()),
                         ('localhost', '8788', False))
        self.assertTrue(box.btn_default.isEnabled())

        # Opening settings alone should not contact the server.
        probed.clear()
        self.shown(box)
        self.assertEqual(probed, [])
        box.hide()

        box.le_host.clear()
        box.le_port.clear()
        box.cb_ssl.setChecked(False)
        box.user_changed_server()
        self.assertIsNone(self.token_fusing.get_server())
        self.assertFalse(box.btn_check.isEnabled())

        # Mid-typing does not mutate server config until editingFinished fires.
        QTest.keyClicks(box.le_host, ' tokens.example ')
        QTest.keyClicks(box.le_port, '8788')
        self.assertIsNone(self.token_fusing.get_server())
        box.le_port.editingFinished.emit()
        self.assertEqual(self.token_fusing.get_server(), ('tokens.example', 8788, False))
        box.cb_ssl.click()
        self.assertEqual(self.token_fusing.get_server(), ('tokens.example', 8788, True))
        probed.clear()
        box.btn_check.click()
        self.assertTrue(any(force is True for _srv, force in probed))

        box.btn_default.click()
        self.assertEqual(self.token_fusing.get_server(), token_wallet.default_server())
        self.assertFalse(box.btn_default.isEnabled())

        # Server status text is HTML-escaped to prevent XSS.
        self.token_fusing.notify_server_status(False, ('Could <u>not</u> connect', '<b>bad & more</b>'))
        box.refresh()
        self.assertIn('&lt;u&gt;not&lt;/u&gt;', box.status_label.text())
        self.assertIn('&lt;b&gt;bad &amp; more&lt;/b&gt;', box.status_label.text())

        # Moving focus across host/port/SSL stays uncommitted until leaving the group or hiding.
        self.shown(box)
        box.le_host.setText('new-host.example')
        box.le_port.setFocus()
        self.patch(QApplication, 'focusWidget', staticmethod(lambda: box.le_port))
        box._on_server_editing_finished()
        self.assertEqual(self.token_fusing.get_server(), token_wallet.default_server())
        box.le_port.setText('9999')
        box.hide()
        self.assertEqual(self.token_fusing.get_server(), ('new-host.example', 9999, True))
        self.token_fusing.notify_server_status(False, ('stale', 'old server'), server=token_wallet.default_server())
        self.assertEqual(self.token_fusing.server_status, (True, ('Ok', '')))

        # Tabbing Host -> Port -> SSL -> outside commits dirty endpoint; erasing port disables Check
        # while preserving existing config, whereas clearing host disables the server.
        box.le_host.clear()
        box.le_port.clear()
        box.user_changed_server()
        box.le_host.setText('tabbed.example')
        box.le_port.setText('8791')
        box.le_port.textEdited.emit('8791')
        self.assertTrue(box.btn_check.isEnabled())
        self.patch(QApplication, 'focusWidget', staticmethod(lambda: box.cb_ssl))
        box._on_server_editing_finished()
        self.assertIsNone(self.token_fusing.get_server())
        self.patch(QApplication, 'focusWidget', staticmethod(lambda: box.btn_default))
        box.eventFilter(box.cb_ssl, QEvent(QEvent.FocusOut))
        self.assertEqual(self.token_fusing.get_server(), ('tabbed.example', 8791, True))

        box.le_port.clear()
        box.le_port.textEdited.emit('')
        self.assertFalse(box.btn_check.isEnabled())
        box._on_check_clicked()
        box.user_changed_server()
        self.assertEqual(self.token_fusing.get_server(), ('tabbed.example', 8791, True))
        box.le_host.clear()
        box.user_changed_server()
        self.assertIsNone(self.token_fusing.get_server())

        # Timer runs only while visible, and newer discovery validation error overrides older connection refusal.
        self.token_fusing.set_server('127.0.0.1', 8788, False)
        box.update_server()
        self.shown(box)
        self.assertTrue(box.timer.isActive())
        self.token_fusing.notify_server_status(False, ('Failed', 'Connection refused'), server=('127.0.0.1', 8788, False))
        self.wait_for(lambda: 'Connection refused' in box.status_label.text(), 'did not refresh')
        done_err = threading.Event()
        with mock.patch.object(token_wallet.token_client, 'fetch_server_tiers',
                               side_effect=token_wallet.FusionError('bad config on server: feerate out of range')):
            self.token_fusing.fetch_server_tiers(force=True, on_done=done_err.set)
            self.assertTrue(done_err.wait(timeout=3))
        self.assertIn('feerate out of range', box.status_text())
        self.assertNotIn('Connection refused', box.status_text())
        box.hide()
        self.assertFalse(box.timer.isActive())

        # Explicit and wildcard tier status lines (wildcard never lists 0000...0000 row in TokenWalletBox).
        self.token_fusing.notify_server_status(True, ('Ok', ''))
        genesis = get_current_genesis_hash()
        self.token_fusing.update_server_tiers(self.token_fusing.get_server(), genesis,
                                              {HEX: (TOKEN_TIER_A,), OTHER_HEX: (TOKEN_TIER_C,)})
        box.refresh()
        self.assertIn('supports 2 token categories (2 quanta)', box.status_label.text())

        wc_tier = token_tier(tt.WILDCARD_CATEGORY, 100)
        self.token_fusing.update_server_tiers(self.token_fusing.get_server(), genesis, {tt.WILDCARD_HEX: (wc_tier,)})
        box.refresh()
        self.assertIn('supports any token category (1 quantum)', box.status_label.text())
        wc_w = self.wallet(tokens=((5 * Q, 800),))
        self.window(wc_w)
        self.added(wc_w, categories=(HEX,), autofuse=True)
        wc_wbox = self.shown(token_qt.TokenWalletBox(self.plugin, wc_w))
        wc_wbox.refresh()
        self.assertEqual((wc_wbox.rows(), wc_wbox.tree.topLevelItem(0).text(3)), ([HEX], 'Supported'))
        self.assertIn('any category', wc_wbox.tree.topLevelItem(0).toolTip(3))
        wc_wbox.hide()

    def test_wallet_box_ticks_status_and_diagnostics(self):
        self.patch(self.plugin, 'get_torport', lambda: None)
        self.patch(self.plugin, 'scan_torport', lambda: None)
        self.token_fusing.set_server('', 0, False)
        wallet = self.wallet(tokens=((5 * Q, 800), (2 * Q + 1, 900)))
        self.chain.fund(wallet, wallet.get_receiving_addresses()[7], 800, 4000, OTHER_CATEGORY)
        self.window(wallet)
        self.added(wallet, categories=(HEX,), autofuse=True)

        box = self.shown(token_qt.TokenWalletBox(self.plugin, wallet))
        box.refresh()
        self.assertEqual(len(self.rows(box)), 2)

        # Ticking updates categories; refresh() blocks signals; wildcard input is rejected.
        item = {box.tree.topLevelItem(i).data(0, Qt.UserRole): box.tree.topLevelItem(i) for i in range(2)}
        item[OTHER_HEX].setCheckState(0, Qt.Checked)
        self.assertEqual(token_wallet.get_categories(wallet), sorted([HEX, OTHER_HEX]))
        stored = []
        orig_set = token_wallet.TokenFusing.set_categories
        self.patch(token_wallet.TokenFusing, 'set_categories', lambda m, w, ids: stored.append(ids) or orig_set(m, w, ids))
        box.refresh()
        self.assertEqual(stored, [])
        box.le_category.setText('00' * 32)
        box.add_category()
        self.assertIn('Wildcard', box._category_error)
        box._category_error = ''

        # Status line uses PlainText and transitions cleanly through missing server, tier cache, cooldown, error.
        self.assertEqual(box.status_label.textFormat(), Qt.PlainText)
        self.assertIn('No CashTokenFusion server is set', box.status_text())
        third_cat = bytes([0x77]) * 32
        third_hex = token_wallet.category_hex(third_cat)
        srv_addr = ('localhost', 8788, False)
        self.token_fusing.set_server(*srv_addr)
        box.refresh()
        self.assertNotIn('Ready', box.status_text())

        self.token_fusing.update_server_tiers(srv_addr, get_current_genesis_hash(),
                                              {HEX: (TOKEN_TIER_A,), third_hex: (token_tier(third_cat, 100),)})
        box.refresh()
        self.assertEqual(box.status_text(), 'Ready: next CashTokenFusion round will start automatically.')
        by_id = {box.tree.topLevelItem(i).data(0, Qt.UserRole): (box.tree.topLevelItem(i).text(2),
                                                                 box.tree.topLevelItem(i).text(3),
                                                                 box.tree.topLevelItem(i).toolTip(3))
                 for i in range(box.tree.topLevelItemCount())}
        self.assertEqual((by_id[HEX][1], by_id[OTHER_HEX][1], by_id[third_hex][:2]),
                         ('Supported', 'Unsupported', ('0 coins', 'Supported')))
        self.assertEqual(box.rows(), [HEX, third_hex, OTHER_HEX])
        self.token_fusing.set_categories(wallet, [OTHER_HEX])
        box.refresh()
        self.assertIn('not supported by the configured CashTokenFusion server', box.status_text())

        # Showing CashTokens tab with unknown (stale) remote server auto-triggers one non-forced refresh.
        remote_srv = ('tokenfusion.pat.mn', 8789, True)
        self.token_fusing.set_server(*remote_srv)
        auto_fetches = []
        orig_fetch = token_wallet.TokenFusing.fetch_server_tiers
        self.patch(token_wallet.TokenFusing, 'fetch_server_tiers',
                   lambda m, *a, **kw: auto_fetches.append((m.get_server(), kw.get('force'))) or False)
        w_auto = self.added(self.wallet(tokens=((5 * Q, 800),)), categories=())
        abox = self.shown(token_qt.TokenWalletBox(self.plugin, w_auto))
        self.assertEqual(auto_fetches, [(remote_srv, False)])
        self.token_fusing.update_server_tiers(remote_srv, get_current_genesis_hash(), {third_hex: (token_tier(third_cat, 100),)})
        abox.hide()
        auto_fetches.clear()
        self.shown(abox)
        self.assertEqual(auto_fetches, [])
        self.assertEqual(abox.rows(), [third_hex, HEX])
        abox.hide()
        self.patch(token_wallet.TokenFusing, 'fetch_server_tiers', orig_fetch)
        self.token_fusing.set_server(*srv_addr)
        self.token_fusing.update_server_tiers(srv_addr, get_current_genesis_hash(),
                                              {HEX: (TOKEN_TIER_A,), third_hex: (token_tier(third_cat, 100),)})

        self.token_fusing.notify_server_status(False, ('Err', '<i>raw</i>'))
        self.assertEqual(box.status_text(), 'Err: <i>raw</i>')
        self.token_fusing.notify_server_status(True, None)
        box.hide()

        # BCMR metadata button, context menu, icons, and token_metadata_updated_signal refresh.
        meta_qt = TokenMetaQt(self.config)
        meta_qt.set_token_display_name(HEX, 'Zebra Coin')
        meta_qt.set_token_ticker_symbol(HEX, 'ZEB')
        meta_qt.set_token_decimals(HEX, 2)
        w_meta = self.added(self.wallet(tokens=((5 * Q, 800),)), categories=())
        # Add an unresolved category starting with '00...' to verify resolved 'Zebra Coin' sorts above it.
        zero_cat = bytes([0x00]) * 31 + bytes([0x01])
        zero_hex = token_wallet.category_hex(zero_cat)
        self.chain.fund(w_meta, w_meta.get_receiving_addresses()[7], 800, 4000, zero_cat)
        win_meta = self.window(w_meta, token_meta=meta_qt)
        win_meta.network = w_meta.network or object()
        opened_props = []
        copied_ids = []
        win_meta.show_edit_token_metadata_dialog = lambda tid: opened_props.append(tid)
        win_meta.copy_to_clipboard = lambda txt: copied_ids.append(txt)
        mbox = self.shown(token_qt.TokenWalletBox(self.plugin, w_meta, token_meta=meta_qt, window=win_meta))
        mbox.refresh()
        self.assertTrue(mbox.btn_fetch_meta.isEnabled())
        self.assertEqual(mbox.rows(), [HEX, third_hex, zero_hex])
        self.assertEqual(mbox._missing_metadata_rows(), [third_hex, zero_hex])
        fetched = []
        import electroncash.token_meta as ec_token_meta

        def fake_download(wallet_arg, tid, timeout=30, **_kw):
            fetched.append((wallet_arg, tid))
            md = ec_token_meta.DownloadedMetaData()
            md.name = 'ParityUSD' if tid == third_hex else 'Zero Token'
            md.symbol = 'PUSD' if tid == third_hex else 'ZERO'
            md.decimals = 2
            return md

        self.patch(ec_token_meta, 'try_to_download_metadata', fake_download)
        mbox.btn_fetch_meta.click()
        self.wait_for(lambda: mbox._meta_fetch_cancel is None and fetched == [(w_meta, third_hex), (w_meta, zero_hex)],
                      'background metadata fetch did not finish')
        # Also verify within unsupported rows, resolved metadata sorts above unresolved digit-prefixed hex IDs.
        zero2_cat = bytes([0x00]) * 31 + bytes([0x02])
        zero2_hex = token_wallet.category_hex(zero2_cat)
        self.chain.fund(w_meta, w_meta.get_receiving_addresses()[8], 800, 4000, zero2_cat)
        mbox.refresh()
        self.assertEqual(mbox.rows(), [HEX, third_hex, zero_hex, zero2_hex])
        by_row = {mbox.tree.topLevelItem(i).data(0, Qt.UserRole): mbox.tree.topLevelItem(i)
                  for i in range(mbox.tree.topLevelItemCount())}
        self.assertEqual(by_row[third_hex].text(0), 'ParityUSD (PUSD)')
        self.assertFalse(by_row[third_hex].icon(0).isNull())
        self.assertTrue(mbox.btn_fetch_meta.isEnabled())  # zero2_hex is still missing metadata
        meta_qt.set_token_display_name(zero2_hex, 'Alpha')
        mbox.refresh()
        self.assertEqual(mbox.rows(), [HEX, third_hex, zero2_hex, zero_hex])
        self.assertFalse(mbox.btn_fetch_meta.isEnabled())
        mbox.tree.setCurrentItem(mbox.tree.topLevelItem(mbox.rows().index(third_hex)))
        self.assertTrue(mbox.btn_fetch_meta.isEnabled())

        # Sequential multi-item fetch is non-blocking and abortable mid-flight.
        fourth_hex = token_wallet.category_hex(bytes([0x88]) * 32)
        fifth_hex = token_wallet.category_hex(bytes([0x99]) * 32)
        entered_second = threading.Event()
        release_second = threading.Event()
        abort_calls = []

        def slow_download(wallet_arg, tid, timeout=30, **_kw):
            abort_calls.append(tid)
            if tid == fifth_hex:
                entered_second.set()
                release_second.wait(3.0)
            md = ec_token_meta.DownloadedMetaData()
            md.name = 'Resolved ' + tid[:4]
            md.symbol = tid[:3].upper()
            md.decimals = 0
            return md

        self.patch(ec_token_meta, 'try_to_download_metadata', slow_download)
        mbox.fetch_category_metadata([fourth_hex, fifth_hex])
        self.assertTrue(entered_second.wait(3.0))
        self.wait_for(lambda: 'Cancel fetch' in mbox.btn_fetch_meta.text() and meta_qt.get_token_display_name(fourth_hex),
                      'first item did not apply while second was in flight')
        mbox.btn_fetch_meta.click()
        self.assertIsNone(mbox._meta_fetch_cancel)
        self.assertEqual(mbox.btn_fetch_meta.text(), 'Fetch metadata')
        release_second.set()
        APP.processEvents()
        self.assertEqual(meta_qt.get_token_display_name(fourth_hex), 'Resolved ' + fourth_hex[:4])
        self.assertIsNone(meta_qt.get_token_display_name(fifth_hex))

        menu = mbox._build_context_menu(third_hex)
        actions = {a.text(): a for a in menu.actions() if not a.isSeparator()}
        self.assertEqual(set(actions), {'Category Properties...', 'Fetch Category Metadata', 'Copy Category ID'})
        actions['Category Properties...'].trigger()
        actions['Copy Category ID'].trigger()
        self.assertEqual((opened_props, copied_ids), ([third_hex], [third_hex]))
        # Verify ElectrumWindow path parents TokenMetaEditorForm to the settings dialog with WindowModal.
        import electroncash_gui.qt.main_window as qt_main_window
        import electroncash_gui.qt.token_meta_edit as qt_token_meta_edit
        created_forms = []

        class StubMetaForm(QMainWindow):
            def __init__(self, parent, tid, *, flags=None, window=None):
                super().__init__(parent)
                created_forms.append((parent, tid, flags, window))

        self.patch(qt_main_window, 'ElectrumWindow', Window)
        self.patch(qt_token_meta_edit, 'TokenMetaEditorForm', StubMetaForm)
        mbox._open_category_properties(third_hex)
        self.assertEqual(created_forms, [(mbox.window(), third_hex, Qt.Dialog, win_meta)])
        self.assertEqual(mbox._edit_meta_dialog.windowModality(), Qt.WindowModal)
        meta_qt.set_token_display_name(third_hex, 'Parity USD')
        win_meta.token_metadata_updated_signal.emit(third_hex)
        self.assertEqual(mbox.tree.topLevelItem(mbox.rows().index(third_hex)).text(0), 'Parity USD (PUSD)')
        mbox.hide()
        self.assertFalse(mbox._meta_signal_connected)
        self.assertIsNone(mbox._edit_meta_dialog)

        # Blocking diagnostics: freezing NFT unblocks address; freezing same-category FT stays blocked.
        w_blk = self.added(self.wallet(tokens=(), bch_coins=(200000,)), categories=(HEX,))
        blk_addr = w_blk.get_receiving_addresses()[0]
        self.chain.fund(w_blk, blk_addr, 800, 5 * Q)
        spam_nft = self.chain.fund(w_blk, blk_addr, 1000, nft=b'\x02')
        st_blk = self.wallet_box_status(w_blk, tiers={HEX: (TOKEN_TIER_A,)})
        self.assertIn('Freeze unwanted dust', st_blk)
        w_blk.set_frozen_coin_state(['%s:%d' % spam_nft], True)
        self.assertIn('Ready', self.wallet_box_status(w_blk, tiers={HEX: (TOKEN_TIER_A,)}))
        same_spam = self.chain.fund(w_blk, blk_addr, 800, 1)
        w_blk.set_frozen_coin_state(['%s:%d' % same_spam], True)
        st_same = self.wallet_box_status(w_blk, tiers={HEX: (TOKEN_TIER_A,)})
        self.assertIn('cannot be split', st_same)
        self.assertNotIn('Freeze unwanted dust', st_same)

        # Multi-round independent BCH, shallow co-located BCH, unabsorbable output plan, and >2 token coins.
        w_lnk = self.wallet(tokens=((5 * Q, 800),), bch_coins=(200000,))
        tx1 = self.token_fusion_into(w_lnk)
        self.chain.confirm(tx1.txid())
        token_wallet.set_fuse_depth(w_lnk, 2)
        self.assertIn('independent BCH', self.wallet_box_status(w_lnk, tiers={HEX: (TOKEN_TIER_A,)}))

        fused_toks = [c for c in w_lnk.get_utxos(tokens_only=True)
                      if c['prevout_hash'] == tx1.txid() and c['token_data'].amount % Q == 0]
        for ft_c in fused_toks:
            self.chain.fund(w_lnk, ft_c['address'], 5000)
        st_coloc = self.wallet_box_status(w_lnk, tiers={HEX: (TOKEN_TIER_A,)})
        self.assertIn('co-located BCH', st_coloc)
        self.assertIn('freeze that co-located BCH', st_coloc)

        w_noplan = self.wallet(tokens=((Q, 1000),), bch_coins=(9_000_000,))
        st_np = self.wallet_box_status(w_noplan, tiers={HEX: (TOKEN_TIER_A,)}, params_key=(23, 1000, 12, 300_000, (10_000,)))
        self.assertNotIn('Ready', st_np)
        self.assertIn('too large', st_np)
        self.assertIn('Prepare coins', st_np)

        w_3tok = self.wallet(tokens=(), bch_coins=(200_000,))
        same_addr = w_3tok.get_receiving_addresses()[0]
        for _ in range(3):
            self.chain.fund(w_3tok, same_addr, 1000, Q)
        st_3 = self.wallet_box_status(w_3tok, tiers={HEX: (TOKEN_TIER_A,)}, params_key=(23, 1000, 12, 300_000, (10_000, 100_000)))
        self.assertIn('consolidate', st_3)
        self.assertNotIn('quantum', st_3)

        # Co-located oversized BCH (with no external BCH), opt-in auto-prepare (default OFF), depth-0 fallback, and 0-conf colocated.
        w_coloc = self.wallet(tokens=(), bch_coins=())
        shared_addr = w_coloc.get_receiving_addresses()[2]
        self.chain.fund(w_coloc, shared_addr, 657, 2500, CATEGORY)
        self.chain.fund(w_coloc, shared_addr, 2_303_004_112)
        win_coloc, shown_txs, shown_dlgs = self.window(w_coloc), [], []
        def _fake_show_tx(tx, tx_desc=None, **kw):
            shown_txs.append((tx, tx_desc))
            d = SimpleNamespace(_closed=False, isVisible=lambda: True, raise_=lambda: None, activateWindow=lambda: None)
            shown_dlgs.append(d)
            return d
        win_coloc.show_transaction = _fake_show_tx
        self.added(w_coloc, categories=(HEX,), autofuse=True)
        srv_p = ('127.0.0.1', 8788, False)
        self.token_fusing.set_server(*srv_p)
        self.token_fusing.update_server_tiers(
            srv_p, get_current_genesis_hash(), {HEX: (token_tier(CATEGORY, 100),)},
            params_key=(23, 1000, 12, 300_000, (10_000, 33_000, 100_000, 330_000, 1_000_000, 3_300_000, 10_000_000, 33_000_000)))
        pbox = self.shown(token_qt.TokenWalletBox(self.plugin, w_coloc, window=win_coloc))
        try:
            st_col = pbox.status_text()
            self.assertFalse(token_wallet.get_auto_prepare(w_coloc) or pbox.chk_auto_prepare.isChecked())
            self.assertTrue('23.03004112 BCH' in st_col and 'Freeze that BCH coin' in st_col and pbox.btn_prepare.isEnabled())
            with mock.patch.object(token_qt.QMessageBox, 'exec_', lambda m: None), \
                 mock.patch.object(token_qt.QMessageBox, 'clickedButton', lambda m: m.defaultButton()), \
                 mock.patch.object(token_qt.QMessageBox, 'warning', side_effect=AssertionError('unexpected warning')):
                pbox.btn_prepare.click()
                prep_tx, prep_desc = shown_txs[0]
                self.assertTrue('Prepare' in prep_desc and sum(td.amount for td in prep_tx.token_datas() if td) == 2500
                                and [v for _t, _a, v in prep_tx.outputs()].count(token_wallet.PREPARE_BCH_TARGET) == 2
                                and all(w_coloc.is_mine(a) for _t, a, _v in prep_tx.outputs()))
                shown_dlgs[0]._closed = True
                self.token_fusing.run()
                self.drain_posted()
                self.assertEqual(len(shown_txs), 1)
                pbox.chk_auto_prepare.click()
                self.token_fusing.run()
                self.drain_posted()
                self.assertTrue(token_wallet.get_auto_prepare(w_coloc) and len(shown_txs) == 2)
                shown_dlgs[1]._closed = True
                self.token_fusing.run()
                self.assertEqual(self.posted, [])
            self.chain.fund(w_coloc, w_coloc.get_receiving_addresses()[3], 614_152)
            pbox.refresh()
            self.assertTrue('Ready' in pbox.status_text() and not pbox.btn_prepare.isEnabled())
            self.chain.fund(w_coloc, shared_addr, 40_000_000, height=0)
            pbox.refresh()
            self.assertTrue('unconfirmed co-located coin' in pbox.status_text() and pbox.btn_prepare.isEnabled())
        finally:
            pbox.close()

        # Discovery error sequence tracking: newer error E2 replaces E1; newer live failure B beats queued callback A.
        w_err = self.wallet(tokens=((5 * Q, 800),), bch_coins=(200_000,))
        self.plugin.add_wallet(w_err, None)
        srv_err = ('127.0.0.1', 8788, False)
        self.token_fusing.set_server(*srv_err)
        box_err = token_qt.TokenWalletBox(self.plugin, w_err)
        try:
            for msg in ('error E1', 'error E2'):
                done_e = threading.Event()
                with mock.patch.object(token_wallet.token_client, 'fetch_server_tiers',
                                       side_effect=token_wallet.FusionError(msg)):
                    box_err._manual_refresh = True
                    self.token_fusing.fetch_server_tiers(force=True, on_done=done_e.set)
                    self.assertTrue(done_e.wait(timeout=3))
                if msg == 'error E1':
                    box_err._on_tiers_updated()
            self.assertIn('error E2', box_err.status_text())
            self.assertNotIn('error E1', box_err.status_text())

            box_err._manual_refresh = True
            done_q = threading.Event()
            with mock.patch.object(token_wallet.token_client, 'fetch_server_tiers',
                                   side_effect=token_wallet.FusionError('stale discovery A')):
                self.token_fusing.fetch_server_tiers(force=True, on_done=done_q.set)
                self.assertTrue(done_q.wait(timeout=3))
            self.token_fusing.notify_server_status(False, ('Failed', 'live error B'), server=srv_err)
            box_err._on_tiers_updated()
            self.assertEqual(box_err._discovery_error, '')
            self.assertIn('live error B', box_err.status_text())
            self.assertNotIn('stale discovery A', box_err.status_text())
        finally:
            box_err.close()

    def test_plugin_qt_integration_passwords_and_coins_tab(self):
        # Local server needs no Tor prompt, and password prompt retries/cancels/deactivates cleanly.
        w_loc = self.added(self.wallet())
        self.token_fusing.set_server('127.0.0.1', 8788, False)
        self.plugin.maybe_prompt_tor_for_tokens(w_loc)
        self.assertFalse(self.posted)

        pw_wallet = self.wallet()
        self.with_password(pw_wallet)
        pw_win = self.window(pw_wallet, remembered_password='stale')
        left = self.answer_password_dialogs('wrong', 'right')
        self.assertEqual(self.plugin.prompt_password(pw_wallet, 'enter pw'), (True, 'right'))
        self.assertEqual((left, pw_win.remembered[pw_wallet]), ([], 'right'))
        pw_win.remembered[pw_wallet] = None
        self.answer_password_dialogs(None)
        self.assertEqual(self.plugin.prompt_password(pw_wallet, 'enter pw'), (False, None))

        # BCH settings changes stop only waiting BCH rounds, leaving token rounds untouched.
        w_mix = self.added(self.wallet(), autofuse=False)
        self.window(w_mix)
        dlg_mix = self.shown(fusion_qt.WalletSettingsDialog(None, self.plugin, w_mix))
        dlg_mix.combo_self_fuse.setCurrentIndex(1)
        for change in (dlg_mix.chose_self_fuse, self.plugin.on_server_changed):
            with self.subTest(change=change.__name__):
                bch = Fusion(self.plugin, w_mix, 'localhost', 8787, False, None, None)
                tokens = self.fusion(w_mix)
                bch.status = tokens.status = ('waiting', '')
                w_mix._fusions.update((bch, tokens))
                w_mix._token_fusions.add(tokens)
                self.plugin.fusions.update({bch: 1.0, tokens: 2.0})
                change()
                self.assertTrue(bch.stopping_if_not_running)
                self.assertFalse(tokens.stopping_if_not_running)
        dlg_mix.close()

        # Identity output omitted from manual fusion menu.
        w_id = self.added(self.wallet(tokens=(), bch_coins=()), autofuse=False)
        win_id = self.window(w_id)
        addr_id = w_id.get_receiving_addresses()[0]
        self.chain.fund_genesis(w_id, addr_id, w_id.get_receiving_addresses()[1], 1000)
        menu = QMenu()
        self.plugin.address_list_context_menu_setup(type('AddrList', (), {'wallet': w_id, 'parent': win_id})(), menu, [addr_id])
        self.assertEqual(menu.actions(), [])

        # Settings widget, single password dialog for both modes, and Coins tab fusion labels.
        self.token_fusing.set_server('tokens.example', 8788, True)
        settings = fusion_qt.SettingsWidget(self.plugin)
        self.windows.append(settings)
        settings.refresh()
        self.assertEqual(settings.token_server_box.le_host.text(), 'tokens.example')

        wallet = self.wallet(tokens=((7 * Q + 13, 800),))
        win = self.window(wallet, token_meta=TokenNames())
        self.added(wallet)
        dialog = fusion_qt.WalletSettingsDialog(None, self.plugin, wallet)
        self.windows.append(dialog)
        self.assertEqual(self.rows(dialog.token_wallet_box),
                         [(True, 'Zebra Coin (ZEB)', '%d.%02d' % divmod(7 * Q + 13, 100), '1 of 1 coin')])
        dialog.close()

        pw_both = self.wallet()
        self.with_password(pw_both)
        pw_both.storage.put(token_wallet.AUTOFUSE_KEY, True)
        Conf(pw_both).autofuse = True
        pw_both_win = self.window(pw_both)
        self.plugin.on_new_window(pw_both_win)
        APP.processEvents()
        dialogs = [w for w in self.plugin.widgets
                   if isinstance(w, fusion_qt.PasswordDialog) and not sip.isdeleted(w) and w.isVisible()]
        self.assertEqual(len(dialogs), 1)
        dialogs[0].pwle.setText('right')
        dialogs[0].pw_entered()
        self.assertTrue(self.token_fusing.is_autofusing(pw_both) and self.plugin.is_autofusing(pw_both))
        pw_both.update_password('right', 'new', encrypt=False)
        self.plugin.on_new_password(pw_both_win, 'right', 'new')
        self.assertEqual(self.token_fusing.autofusing_wallets[pw_both], 'new')

        self.plugin.on_new_window(win)
        APP.processEvents()

        def coin_row(coin, flags):
            it = QTreeWidgetItem(win.utxo_list)
            it.setData(0, CoinList.DataRoles.frozen_flags, flags)
            self.plugin.utxo_list_item_setup(win.utxo_list, it, coin, W.outpoint(coin))
            col = self.plugin.find_utxo_list_fusion_column(win.utxo_list, just_column=True)
            return it.text(col), not it.icon(col).isNull(), it.toolTip(col)

        pre_coin, = wallet.get_utxos(tokens_only=True)
        self.assertEqual(coin_row(pre_coin, 't'), ('Unfused', False, ''))
        txid = self.token_fusion_into(wallet).txid()
        coins = {c['prevout_n']: c for c in W.fusion_coins(wallet) if c['prevout_hash'] == txid}
        rem_tip = 'Unfused sub-quantum remainder from a CashTokenFusion round.'
        self.assertEqual({n: coin_row(c, 't' if c['token_data'] else '') for n, c in coins.items()},
                         {1: ('Fused', True, ''), 2: ('Fused', True, ''),
                          3: ('Unfused', False, rem_tip), 4: ('Fused', True, '')})
        self.chain.confirm(txid)
        coins = {c['prevout_n']: c for c in W.fusion_coins(wallet) if c['prevout_hash'] == txid}
        token_wallet.set_fuse_depth(wallet, 2)
        self.assertEqual(coin_row(coins[1], 't'), ('Partial 1/2', True, ''))
        self.assertEqual(coin_row(coins[3], 't'), ('Unfused', False, rem_tip))
        token_wallet.set_fuse_depth(wallet, 1)
        self.assertEqual(coin_row(coins[1], 't'), ('Fused', True, ''))
        nft_coin = dict(pre_coin, token_data=ec_token.OutputData(id=CATEGORY, amount=0, bitfield=ec_token.Structure.HasNFT))
        self.assertEqual(token_qt.token_coin_status(self.plugin, wallet, nft_coin),
                         ('CashToken NFT', False, 'NFTs cannot be fused.'))

    def test_bch_tokens_checkboxes_status_button_and_fusions_window(self):
        third_hex = token_wallet.category_hex(bytes([0x33]) * 32)
        unconf_cat, nft_cat = bytes([0x44]) * 32, bytes([0x55]) * 32
        unconf_hex, nft_hex = token_wallet.category_hex(unconf_cat), token_wallet.category_hex(nft_cat)

        wallet = self.wallet(tokens=((5 * Q, 800),))
        self.chain.fund(wallet, wallet.get_receiving_addresses()[7], 800, 4000, OTHER_CATEGORY)
        self.chain.fund(wallet, wallet.get_receiving_addresses()[8], 800, 3000, unconf_cat, height=0)
        self.chain.fund(wallet, wallet.get_receiving_addresses()[9], 1000, 0, nft_cat, nft=b'\x01')
        win = self.window(wallet, token_meta=TokenNames())
        self.plugin.on_new_window(win)
        APP.processEvents()
        button = win._cashfusion_button()
        dialog = self.shown(fusion_qt.WalletSettingsDialog(None, self.plugin, wallet))
        box = dialog.token_wallet_box

        def assert_modes(bch, tok):
            self.assertEqual((self.plugin.is_autofusing(wallet), self.token_fusing.is_autofusing(wallet)), (bch, tok))
            self.assertEqual((dialog.chk_autofuse_bch.isChecked(), dialog.chk_autofuse_tokens.isChecked()), (bch, tok))
            self.assertEqual((button.action_toggle_bch.isChecked(), button.action_toggle_tokens.isChecked()), (bch, tok))

        self.assertEqual([dialog.tabs.tabText(i) for i in range(dialog.tabs.count())], ['BCH', 'CashTokens'])
        assert_modes(False, False)
        self.assertEqual(set(box.rows()), {HEX, OTHER_HEX, unconf_hex})
        self.assertNotIn(nft_hex, box.rows())

        # Manual category add + All/None + spinbox depth + mode toggles.
        box.le_category.setText('not-a-category')
        box.btn_add_category.click()
        self.assertIn('64 hexadecimal', box.status_label.text())
        box.le_category.setText('  ' + third_hex.upper() + '  ')
        box.btn_add_category.click()
        self.assertEqual((box.le_category.text(), token_wallet.get_categories(wallet)), ('', [third_hex]))
        box.btn_select_all.click()
        self.assertEqual(token_wallet.get_categories(wallet), sorted([HEX, OTHER_HEX, third_hex, unconf_hex]))
        box.btn_select_none.click()
        self.assertEqual(token_wallet.get_categories(wallet), [])

        dialog.chk_autofuse_tokens.click()
        self.assertIs(dialog.tabs.currentWidget(), dialog.tokens_tab)
        assert_modes(False, True)
        box.spin_depth.setValue(3)
        self.assertEqual(token_wallet.get_fuse_depth(wallet), 3)
        box.spin_depth.setValue(1)

        for action, expected in (
            (button.toggle_autofuse, (False, False)),
            (button.toggle_autofuse, (False, True)),
            (dialog.chk_autofuse_bch.click, (True, True)),
            (button.toggle_autofuse, (False, False)),
            (button.toggle_autofuse, (True, True)),
            (button.toggle_token_autofuse, (True, False)),
            (button.toggle_bch_autofuse, (False, False)),
            (button.toggle_autofuse, (True, False)),
        ):
            action()
            assert_modes(*expected)
        dialog.close()

        # Cancelled or wrong-password resume on encrypted wallet preserves _paused_targets.
        w_pw = self.wallet(tokens=((5 * Q, 800),), bch_coins=(200_000,))
        self.with_password(w_pw, 'secret')
        win_pw = self.window(w_pw)
        self.plugin.add_wallet(w_pw, None)
        btn_pw = fusion_qt.FusionButton(self.plugin, w_pw)
        win_pw._cashfusion_button = weakref.ref(btn_pw)
        orig_wfw = self.plugin.window_for_wallet
        self.plugin.window_for_wallet = lambda w: (win_pw if w is w_pw else orig_wfw(w))
        try:
            self.token_fusing.enable_autofusing(w_pw, 'secret')
            btn_pw.toggle_autofuse()
            self.assertEqual(btn_pw._paused_targets, (False, True))
            with mock.patch.object(self.plugin, 'prompt_password', return_value=(False, None)):
                self.assertFalse(self.plugin.set_token_autofuse(w_pw, True))
            self.assertEqual(btn_pw._paused_targets, (False, True))
            with mock.patch.object(self.plugin, 'prompt_password', return_value=(True, 'wrong')):
                btn_pw.toggle_autofuse()
            self.assertEqual(btn_pw._paused_targets, (False, True))
            with mock.patch.object(self.plugin, 'prompt_password', return_value=(True, 'secret')):
                btn_pw.toggle_autofuse()
            self.assertIsNone(btn_pw._paused_targets)
            self.assertTrue(self.token_fusing.is_autofusing(w_pw) and not self.plugin.is_autofusing(w_pw))
        finally:
            self.plugin.window_for_wallet = orig_wfw
            self.token_fusing.disable_autofusing(w_pw)
            btn_pw.close()

        # FusionsWindow Asset column, fallback token metadata, and "Hide CashFusions" history filter.
        f_bch = Fusion(self.plugin, wallet, 'localhost', 8787, False, None, None)
        f_named = TokenFusion(self.plugin, wallet, 'localhost', 8788, False, None, None, CATEGORY)
        f_raw = TokenFusion(self.plugin, wallet, 'localhost', 8788, False, None, None, OTHER_CATEGORY)
        f_bch.status = ('waiting', '30% full (3 of 12 pools)')
        f_named.status = ('waiting', '62% full (1 of 3 pools)')
        f_raw.status = ('running', 'round 0')
        self.assertEqual(f_bch.tx_label_prefix(), 'CashFusion')
        self.assertEqual(f_named.tx_label_prefix(), 'CashTokenFusion (Zebra Coin (ZEB))')
        with self.plugin.lock:
            self.plugin.fusions.update({f_bch: 1.0, f_named: 2.0, f_raw: 3.0})
        fwin = self.shown(fusion_qt.FusionsWindow(self.plugin))
        tree = fwin.t_active_fusions
        self.assertEqual([tree.headerItem().text(i) for i in range(tree.columnCount())],
                         ['Wallet', 'Asset', 'Status', 'Status Extra'])
        rows = [(tree.topLevelItem(i).text(1), tree.topLevelItem(i).toolTip(1),
                 tree.topLevelItem(i).text(2), tree.topLevelItem(i).text(3))
                for i in range(tree.topLevelItemCount())]
        self.assertEqual(rows, [
            (OTHER_SHORT, OTHER_HEX, 'running', 'round 0'),
            ('Zebra Coin (ZEB)', f'Zebra Coin (ZEB)\n{HEX}', 'waiting', '62% full (1 of 3 pools)'),
            ('BCH', 'BCH', 'waiting', '30% full (3 of 12 pools)'),
        ])
        fwin.close()

        self.plugin._hide_history_txs = True
        self.assertTrue(self.plugin.history_list_filter(None, None, 'CashFusion 3\u21e25, 0.01 BCH'))
        self.assertTrue(self.plugin.history_list_filter(None, None, 'CashTokenFusion (Zebra Coin (ZEB)) 6\u21e211'))
        self.assertFalse(self.plugin.history_list_filter(None, None, 'Sent payment'))
        self.plugin._hide_history_txs = False


class SendWindow(ElectrumWindow):
    """Build the real Send tab without starting the rest of the application."""
    token_metadata_updated_signal = pyqtSignal(str)

    def __init__(self, wallet, config):
        QMainWindow.__init__(self)
        self.wallet, self.config = wallet, config
        wallet.weak_window = weakref.ref(self)
        self.gui_object = self
        self.token_meta = TokenMetaQt(config)
        self.invoices, self.fx = wallet.invoices, None
        self.payment_request = None
        self.seed_button, self.password_button = QPushButton(self), QPushButton(self)
        self.completions = QStringListModel()
        self.num_zeros, self.decimal_point = 0, 8
        self.is_token_tx = self.not_enough_funds = self.op_return_toolong = False
        self.utxo_list = CoinList(wallet)
        self.send_tab = self.create_send_tab()


class TestSendRefresh(QtCase):
    def setUp(self):
        super().setUp()
        self.w = self.added(self.wallet(tokens=((32, 800), (45, 800))), autofuse=False)
        self.coins = sorted(self.w.get_utxos(tokens_only=True), key=lambda c: c['token_data'].amount)
        self.win = SendWindow(self.w, self.config)
        self.addCleanup(self.win.deleteLater)
        self.payto = self.w.get_receiving_addresses()[8]

    def refresh(self):
        self.plugin.update_coins_ui(self.w)
        self.drain_posted()

    def open_dialog(self, coins, amount=None, **kwargs):
        form = self.win._send_token_form = self.shown(SendTokenForm(self.win, coins, **kwargs))
        form.te_payto.setText(self.payto.to_token_string())
        if amount is not None:
            editor = form.tw_tok.findChild(QLineEdit, 'le')
            editor.setText(str(amount))
            editor.editingFinished.emit()
            self.assertTrue(form.but_preview_tx.isEnabled())
        return form

    def test_send_tab_and_dialog_refresh_semantics(self):
        # Reservation must not shrink an in-progress payment amount.
        form = self.open_dialog(self.coins, 50)
        form.tw_tok.findChild(QLineEdit, 'le').setText('70')
        for reserved in (True, False):
            self.w.set_frozen_coin_state(self.coins[:1], reserved, temporary=True)
            self.refresh()
            self.assertEqual(form.make_token_send_spec().send_fungible_amounts[HEX], 70)
            self.assertEqual(form.but_preview_tx.isEnabled(), not reserved)
        form.close()

        # Unfreezing a coin must not expand an explicit coin selection.
        released, selected = sorted(self.coins, key=W.outpoint)
        self.w.set_frozen_coin_state([released], True, temporary=True)
        form_sel = self.open_dialog([selected], 5)
        self.w.set_frozen_coin_state([released], False)
        self.refresh()
        spec = form_sel.make_token_send_spec()
        self.assertEqual(set(spec.token_utxos), {form_sel.get_outpoint_longname(selected)})
        tx = self.w.make_token_send_tx(self.config, spec)
        self.assertEqual([W.outpoint(c) for c in tx.inputs() if c.get('token_data')], [W.outpoint(selected)])
        form_sel.close()

        # Send tab preserves typed amount and refuses to turn an unavailable category into BCH-only.
        previews, errors = [], []
        self.win.show_transaction = lambda tx_p, *args: previews.append(any(tx_p.token_datas()))
        self.win.show_error = errors.append
        self.win.payto_e.setText(self.payto.to_token_string())
        self.win.token_c.setCurrentIndex(1)
        self.win.token_amount_e.setText('5')
        self.win.amount_e.setAmount(10000)
        self.refresh()
        self.assertEqual((self.win.token_c.currentData(), self.win.token_amount_e.text()), (HEX, '5'))
        self.win.preview_button.click()
        self.assertEqual(previews, [True])
        self.w.set_frozen_coin_state(self.coins, True, temporary=True)
        self.assertFalse(self.win.send_token_util.get_ft_send_spec(self.payto, HEX, 5, self.win.tokens).token_utxos)
        self.refresh()
        self.win.preview_button.click()
        self.assertEqual((previews, errors), ([True], ['Not enough funds']))
        with self.assertRaises(NotEnoughFunds):
            self.win.send_token_util.estimate_max_bch_amount(HEX)
        self.w.set_frozen_coin_state(self.coins, False)
        self.refresh()
        self.win.preview_button.click()
        self.assertEqual(previews, [True, True])

        # Edit and mint forms are not filtered or reloaded; inactive plugin & deleted dialog stay safe.
        Conf(self.w).spend_only_fused_coins = True
        flags = ec_token.Structure.HasNFT | ec_token.Capability.Minting
        baton = dict(self.coins[0], token_data=ec_token.OutputData(id=CATEGORY, amount=0, bitfield=flags))
        for mode in (SendTokenForm.FormMode.edit, SendTokenForm.FormMode.mint):
            fm = self.open_dialog([baton], form_mode=mode)
            self.assertEqual(fm.extra_plugin_controls_hbox.count(), 0)
            self.w.set_frozen_coin_state([baton], True, temporary=True)
            self.refresh()
            self.assertEqual(list(fm.utxos_by_name.values()), [baton])
            self.w.set_frozen_coin_state([baton], False)
            fm.close()
        self.plugin.active = False
        fi = self.open_dialog(self.coins)
        self.assertEqual((fi.extra_plugin_controls_hbox.count(), len(fi.utxos_by_name)), (0, 2))
        self.assertIsNone(self.plugin.token_send_not_enough_funds_extra(fi))
        sip.delete(fi)
        self.refresh()
        self.assertEqual(len(self.win.tokens[HEX]), 2)

    def test_dialog_fused_filter_nft_and_leaf_preservation(self):
        # Local fused-only dialog filter follows newly fused outputs without changing global preference.
        Conf(self.w).spend_only_fused_coins = True
        form = self.open_dialog(self.coins, follow_categories={HEX})
        checkbox = form.extra_plugin_controls_hbox.itemAt(0).widget()
        self.assertTrue(checkbox.isChecked() and form.gb_ft.isHidden())
        txid = self.token_fusion_into(self.w, token_coin=self.coins[0], token_tier=token_tier(quantum=5)).txid()
        self.refresh()
        self.assertFalse(form.gb_ft.isHidden())
        spec = form.make_token_send_spec()
        self.assertEqual((set(spec.token_utxos), set(spec.non_token_utxos)), ({txid + ':1', txid + ':2'}, {txid + ':4'}))
        form.token_fungible_to_spend[HEX] = 50
        self.assertEqual(self.plugin.token_send_not_enough_funds_extra(form), '2 unfused token coins left out')
        form.token_fungible_to_spend[HEX] = 0
        checkbox.click()
        self.assertIsNone(self.plugin.token_send_not_enough_funds_extra(form))
        self.assertTrue(Conf(self.w).spend_only_fused_coins)
        token_wallet.set_fuse_depth(self.w, 2)
        self.refresh()
        self.assertFalse(self.win.tokens)
        Conf(self.w).spend_only_fused_coins = False
        token_wallet.set_fuse_depth(self.w, 1)
        self.refresh()
        self.assertIn((txid, 3), {W.outpoint(c) for c in self.win.tokens[HEX]})
        form.close()

        # Explicit leaf selection (even from a one-shot generator) survives temporary disappearance.
        selected = self.coins[1]
        form_leaf = self.open_dialog((c for c in (selected,)), 5)
        orig_get_utxos = self.w.get_utxos
        self.w.get_utxos = lambda *a, **kw: []
        try:
            form_leaf.reload_utxos()
            self.assertEqual(form_leaf.utxos_by_name, {})
        finally:
            self.w.get_utxos = orig_get_utxos
        form_leaf.reload_utxos()
        self.assertEqual(list(form_leaf.utxos_by_name.values()), [selected])
        form_leaf.close()

        # Mixed FT+NFT preserves unavailable requested NFT, disables Preview, updates count string,
        # handles frozen NFT in _estimate_max_amount, and distinguishes missing minting baton.
        nft_addr = self.w.get_receiving_addresses()[12]
        nft_tx, _ = self.chain.fund(self.w, nft_addr, 800, 0, nft=b'')
        nft_tx2, _ = self.chain.fund(self.w, nft_addr, 800, 0, nft=b'\x01')
        live_nft = next(c for c in self.w.get_utxos(tokens_only=True) if c['prevout_hash'] == nft_tx)
        live_nft2 = next(c for c in self.w.get_utxos(tokens_only=True) if c['prevout_hash'] == nft_tx2)
        fused_ft = next(c for c in self.w.get_utxos(tokens_only=True) if c['prevout_hash'] == txid and c['prevout_n'] == 1)
        form_mix = self.open_dialog([fused_ft, live_nft, live_nft2], amount=fused_ft['token_data'].amount)
        try:
            n1 = form_mix.get_outpoint_longname(live_nft)
            n2 = form_mix.get_outpoint_longname(live_nft2)
            form_mix.token_nfts_selected[HEX] = {n1, n2}
            form_mix.on_ui_state_changed()
            self.assertTrue(form_mix.but_preview_tx.isEnabled())
            self.w.set_frozen_coin_state([live_nft], True, temporary=True)
            form_mix.reload_utxos()
            self.assertEqual(form_mix.get_nfts_selected_str(HEX), '2/2 (1 unavailable)')
            self.assertFalse(form_mix.but_preview_tx.isEnabled())
            self.assertIsNone(form_mix._estimate_max_amount())
            self.assertIn('Selected NFT is no longer available', form_mix.not_enough_funds_msg())
            form_mix.token_nfts_selected[HEX].discard(n1)
            form_mix.on_ui_state_changed()
            self.assertTrue(form_mix.but_preview_tx.isEnabled())
        finally:
            self.w.set_frozen_coin_state([live_nft], False)
            form_mix.close()

        baton_flags = ec_token.Structure.HasNFT | ec_token.Capability.Minting
        baton = dict(self.coins[0], token_data=ec_token.OutputData(id=CATEGORY, amount=0, bitfield=baton_flags))
        form_mint = self.open_dialog([baton], form_mode=SendTokenForm.FormMode.mint)
        try:
            form_mint.nfts_to_mint.append({
                'baton_name': form_mint.get_outpoint_longname(baton), 'commitment': b'',
                'capability': ec_token.Capability.NoCapability, 'copies': 1,
            })
            form_mint.utxos_by_name.clear()
            self.assertIn('minting baton', form_mint.not_enough_funds_msg().lower())
        finally:
            form_mint.close()

    def test_keep_fused_and_spendable_coin_filter_fail_closed(self):
        # Missing fusion caches or storage failure inside keep_fused clears candidate list fail-closed.
        w_nocache = self.wallet(tokens=((20, 800),))
        sample = list(w_nocache.get_utxos(tokens_only=True))
        self.assertTrue(sample)
        self.plugin.keep_fused(w_nocache, sample)
        self.assertEqual(sample, [])

        w_nocache._cashfusion_is_fuz_txid_cache = {}
        sample_bch = list(w_nocache.get_utxos(exclude_tokens=True))
        Conf(w_nocache).spend_only_fused_coins = True
        self.plugin.spendable_coin_filter(SimpleNamespace(wallet=w_nocache, config=self.config), sample_bch)
        self.assertEqual(sample_bch, [])

        def _storage_err(_w):
            raise RuntimeError('storage failure')

        orig_depth = token_wallet.get_fuse_depth
        token_wallet.get_fuse_depth = _storage_err
        try:
            fail_coins = list(self.w.get_utxos(tokens_only=True))
            with self.assertRaisesRegex(RuntimeError, 'storage failure'):
                self.plugin.keep_fused(self.w, fail_coins)
            self.assertEqual(fail_coins, [])
        finally:
            token_wallet.get_fuse_depth = orig_depth

        # Stale spent fused BCH never populates _cashfusion_address_cache or authorizes an unfused sibling.
        w_sp = self.wallet(tokens=((5 * Q, 800),), bch_coins=(200000,))
        self.plugin.add_wallet(w_sp, None)
        tx_f = self.token_fusion_into(w_sp)
        self.chain.confirm(tx_f.txid())
        fused_bch = next(c for c in w_sp.get_utxos(exclude_tokens=True) if c['prevout_hash'] == tx_f.txid())
        addr_a = fused_bch['address']
        self.chain.fund(w_sp, addr_a, 50000)
        unfused_u = next(c for c in w_sp.get_addr_utxo(addr_a).values() if c['prevout_hash'] != tx_f.txid())
        self.spend_bch_coin(w_sp, fused_bch, w_sp.get_receiving_addresses()[10])
        stale = [dict(fused_bch), dict(unfused_u)]
        self.plugin.keep_fused(w_sp, stale)
        self.assertEqual(stale, [])
        self.assertNotIn(addr_a, w_sp._cashfusion_address_cache)
        self.assertFalse(self.plugin.is_fuz_address(w_sp, addr_a))

        # Live UTXO checks: unconfirmed under confirmed_only, temporarily frozen coin, and frozen address
        # are rejected while external sweep coins are preserved.
        w_live = self.wallet(tokens=((5 * Q, 800),), bch_coins=(200000,))
        self.plugin.add_wallet(w_live, None)
        tx_l = self.token_fusion_into(w_live)
        _es, _eu, ext_pub = gen_keypair()
        ext_addr = Address.from_pubkey(ext_pub)
        ext_coin = dict(prevout_hash='ff' * 32, prevout_n=0, address=ext_addr, value=50000,
                        height=100, is_frozen_coin=False, token_data=None, slp_token=None, coinbase=False)
        win_live = SimpleNamespace(wallet=w_live, config=self.config, tx_external_keypairs={ext_pub.hex(): (_es, True)})
        Conf(w_live).spend_only_fused_coins = True
        unconf_bch = next(c for c in w_live.get_utxos(exclude_tokens=True) if c['prevout_hash'] == tx_l.txid())
        unconf_tok = next(c for c in w_live.get_utxos(tokens_only=True)
                          if c['prevout_hash'] == tx_l.txid() and c['token_data'].amount % Q == 0)
        self.config.set_key('confirmed_only', True, save=False)
        try:
            c1, c2 = [dict(unconf_bch, height=100)], [dict(unconf_tok, height=100)]
            self.plugin.spendable_coin_filter(win_live, c1)
            self.plugin.spendable_token_filter(win_live, c2)
            self.assertEqual((c1, c2), ([], []))
        finally:
            self.config.set_key('confirmed_only', False, save=False)

        self.chain.confirm(tx_l.txid())
        bch_l = next(c for c in w_live.get_utxos(exclude_tokens=True) if c['prevout_hash'] == tx_l.txid())
        tok_l = next(c for c in w_live.get_utxos(tokens_only=True)
                     if c['prevout_hash'] == tx_l.txid() and c['token_data'].amount % Q == 0)
        bch_name = f"{bch_l['prevout_hash']}:{bch_l['prevout_n']}"
        w_live.set_frozen_coin_state([bch_name], True, temporary=True)
        try:
            cand_kf = [dict(bch_l)]
            self.plugin.keep_fused(w_live, cand_kf)
            self.assertEqual(cand_kf, [])
            cand_sf = [dict(bch_l), dict(ext_coin)]
            self.plugin.spendable_coin_filter(win_live, cand_sf)
            self.assertEqual([c['address'] for c in cand_sf], [ext_addr])
        finally:
            w_live.set_frozen_coin_state([bch_name], False, temporary=True)
        w_live.set_frozen_state([tok_l['address']], True)
        try:
            cand_frz = [dict(tok_l)]
            self.plugin.keep_fused(w_live, cand_frz)
            self.assertEqual(cand_frz, [])
        finally:
            w_live.set_frozen_state([tok_l['address']], False)


if __name__ == '__main__':
    unittest.main()
