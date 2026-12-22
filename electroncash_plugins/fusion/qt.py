#!/usr/bin/env python3
#
# Electron Cash - a lightweight Bitcoin Cash client
# CashFusion - an advanced coin anonymizer
#
# Copyright (C) 2020 Mark B. Lundeberg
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
import threading
import weakref

from functools import partial
from typing import Optional

from PyQt5.QtCore import *
from PyQt5.QtGui import *
from PyQt5.QtWidgets import *

from electroncash import networks
from electroncash.address import Address
from electroncash.i18n import _, ngettext, pgettext
from electroncash.plugins import hook, run_hook
from electroncash.util import (
    do_in_main_thread, finalization_print_error, format_satoshis_plain, InvalidPassword, inv_dict, print_error,
    PrintError, profiler)
from electroncash.wallet import Abstract_Wallet
from electroncash_gui.qt.amountedit import BTCAmountEdit
from electroncash_gui.qt.main_window import ElectrumWindow, StatusBarButton
from electroncash_gui.qt.popup_widget import ShowPopupLabel, KillPopupLabel
from electroncash_gui.qt.util import (
    Buttons, CancelButton, CloseButton, ColorScheme, OkButton, WaitingDialog, WindowModalDialog)
from electroncash_gui.qt.utils import PortValidator, UserPortValidator

from . import token_qt, token_wallet
from .conf import Conf, Global
from .fusion import can_fuse_from, can_fuse_to
from .server import Params
from .plugin import FusionPlugin, TOR_PORTS, COIN_FRACTION_FUDGE_FACTOR, select_coins, MAX_LIMIT_FUSE_DEPTH
from .util import get_coin_name

from pathlib import Path
heredir = Path(__file__).parent
icon_fusion_logo = QIcon(str(heredir / 'Cash Fusion Logo - No Text.svg'))
icon_fusion_logo_gray = QIcon(str(heredir / 'Cash Fusion Logo - No Text Gray.svg'))
image_red_exclamation = QImage(str(heredir / 'red_exclamation.png'))


class Plugin(FusionPlugin, QObject):
    server_status_changed_signal = pyqtSignal(bool, tuple)

    fusions_win = None
    weak_settings_tab = None
    gui = None
    initted = False
    last_server_status = (True, ("Ok", ''))
    _hide_history_txs = False

    def __init__(self, *args, **kwargs):
        QObject.__init__(self)  # parentless top-level QObject. We need this type for the signal.
        FusionPlugin.__init__(self, *args, **kwargs) # gives us self.config
        self.widgets = weakref.WeakSet() # widgets we made, that need to be hidden & deleted when plugin is disabled
        self._token_prep_dialogs = weakref.WeakKeyDictionary()
        self._hide_history_txs = Global(self.config).hide_history_txs
        self.token_fusing.on_prepare_needed = lambda w, p: do_in_main_thread(self._show_auto_prepare_dialog, w, p)

    def _show_auto_prepare_dialog(self, wallet, plan):
        if (not self.active or not token_wallet.get_auto_prepare(wallet)
                or not self.token_fusing.is_autofusing(wallet) or self.token_fusing.live_fusions(wallet)):
            return
        existing = self._token_prep_dialogs.get(wallet)
        try:
            if existing is not None and not getattr(existing, '_closed', False) and existing.isVisible():
                return
        except RuntimeError:
            pass
        win = self.window_for_wallet(wallet)
        dlg = token_qt.open_prepare_dialog(self, wallet, win, plan) if win is not None else None
        if dlg is not None:
            self._token_prep_dialogs[wallet] = dlg

    def on_close(self):
        self.token_fusing.on_prepare_needed = None
        super().on_close()
        if not self.gui:  # can happen if is_available() is False
            return
        # Shut down plugin.
        # This can be triggered from one wallet's window while
        # other wallets' windows have plugin-related modals open.
        for window in self.gui.windows:
            # this could be slow since it touches windows one by one... could optimize this by dispatching simultaneously.
            self.on_close_window(window)
        # Clean up
        for w in self.widgets:
            try:
                w.setParent(None)
                w.close()
                w.hide()
                w.deleteLater()
            except Exception:
                # could be <RuntimeError: wrapped C/C++ object of type SettingsDialog has been deleted> but really we just want to suppress all exceptions
                pass
        # clean up member attributes to be tidy
        self.fusions_win = None  # should trigger a deletion of object if not already dead
        self.weak_settings_tab = None
        self.gui = None
        self.initted = False

    @hook
    def init_qt(self, gui):
        # This gets called when this plugin is initialized, but also when
        # any other plugin is initialized after us.
        if self.initted:
            return
        self.initted = self.active = True  # self.active is declared in super
        self.gui = gui
        if self.gui.nd:
            # since a network dialog already exists, let's create the settings
            # tab now.
            self.on_network_dialog(self.gui.nd)

        # We also have to find which windows are already open, and make
        # them work with fusion.
        for window in self.gui.windows:
            self.on_new_window(window)

    @hook
    def address_list_context_menu_setup(self, address_list, menu, addrs):
        if not self.active:
            return
        wallet = address_list.wallet
        window = address_list.parent
        network = wallet.network
        if not (can_fuse_from(wallet) and can_fuse_to(wallet) and network):
            return
        if not hasattr(wallet, '_fusions'):
            # that's a bug... all wallets should have this
            return

        coins = wallet.get_utxos(addrs, exclude_frozen=True, mature=True, confirmed_only=True, exclude_slp=True,
                                 exclude_tokens=True)
        protected = token_wallet.identity_outpoints(wallet)
        if protected:
            coins = [c for c in coins if (c['prevout_hash'], c['prevout_n']) not in protected]

        def start_fusion():
            def do_it(password):
                try:
                    with wallet.lock:
                        if not hasattr(wallet, '_fusions'):
                            return
                        self.start_fusion(wallet, password, coins)
                except RuntimeError as e:
                    window.show_error(_('CashFusion failed: {error_message}').format(error_message=str(e)))
                    return
                window.show_message(ngettext("One coin has been sent to CashFusion for fusing.",
                                             "{count} coins have been sent to CashFusion for fusing.",
                                             len(coins)).format(count=len(coins)))

            has_pw, password = Plugin.get_cached_pw(wallet)
            if has_pw and password is None:
                d = PasswordDialog(wallet, _("Enter your password to fuse these coins"), do_it)
                d.show()
                self.widgets.add(d)
            else:
                do_it(password)

        if coins:
            menu.addAction(ngettext("Input one coin to CashFusion",
                                    "Input {count} coins to CashFusion",
                                    len(coins)).format(count=len(coins)),
                           start_fusion)

    @staticmethod
    def get_spend_only_fused_coins_checkbox_attributes(wallet):
        fuse_depth = Conf(wallet).fuse_depth
        if fuse_depth > 0:
            label = ngettext("Spend only fused coins, minimum {min} fusion",
                             "Spend only fused coins, minimum {min} fusions",
                             fuse_depth).format(min=fuse_depth)
            tooltip = ngettext("If checked, only spend coins that have been anonymized by\n"
                               "CashFusion, after having been fused at least {min} time.",
                               "If checked, only spend coins that have been anonymized by\n"
                               "CashFusion, after having been fused at least {min} times.",
                               fuse_depth).format(min=fuse_depth)
        else:
            label = _("Spend only fused coins")
            tooltip = _("If checked, only spend coins that have been\n"
                        "anonymized by CashFusion at least once.")
        return label, tooltip

    @hook
    def on_new_window(self, window):
        # Called on initial plugin load (if enabled) and every new window; only once per window.
        wallet = window.wallet

        can_fuse = self.wallet_can_fuse(wallet)
        if can_fuse:
            sbbtn = FusionButton(self, wallet)
            self.server_status_changed_signal.connect(sbbtn.update_server_error)
        else:
            # If we can not fuse we create a dummy fusion button that just displays a message
            sbmsg = _('This wallet cannot be used with CashFusion.\n\n'
                      'Please use a standard deterministic spending wallet with CashFusion.')
            sbbtn = DisabledFusionButton(wallet, sbmsg)

        # bit of a dirty hack, to insert our status bar icon (always using index 4, should put us just after the password-changer icon)
        sb = window.statusBar()
        sb.insertPermanentWidget(4, sbbtn)
        self.widgets.add(sbbtn)
        window._cashfusion_button = weakref.ref(sbbtn)

        if not can_fuse:
            # don't do anything with non-fusable wallets
            # (if inter-wallet fusing is added, this should change.)
            return

        # NEW! Set up the send tab "Spend only fused coins" checkbox/control
        if hasattr(window, 'send_tab_extra_plugin_controls_hbox'):
            hbox = window.send_tab_extra_plugin_controls_hbox
            label, tooltip = self.get_spend_only_fused_coins_checkbox_attributes(wallet)
            spend_only_fused_chk = QCheckBox(label)
            spend_only_fused_chk.setObjectName('spend_only_fused_chk')
            spend_only_fused_chk.setToolTip(tooltip)
            hbox.insertWidget(0, spend_only_fused_chk)
            spend_only_fused_chk.setChecked(Conf(wallet).spend_only_fused_coins)
            weak_window = weakref.ref(window)
            def on_chk(b):
                window = weak_window()
                if window:
                    wallet = window.wallet
                    Conf(wallet).spend_only_fused_coins = b
                    if hasattr(window, 'update_sent_token_combobox'):
                        window.update_sent_token_combobox()  # update token pool before fee/max recalculation
                    window.do_update_fee()  # trigger send tab to re-calculate things
            spend_only_fused_chk.toggled.connect(on_chk)
            self.widgets.add(spend_only_fused_chk)

        want_autofuse = Conf(wallet).autofuse
        self.add_wallet(wallet, window.gui_object.get_cached_password(wallet))
        sbbtn.update_state()
        if hasattr(window, 'update_sent_token_combobox'):
            window.update_sent_token_combobox()  # the send tab's tokens, now that spendable_token_filter can see

        # Set up the utxo_list column
        self.patch_utxo_list(window.utxo_list)

        # prompt for password if auto-fuse was enabled (BCH CashFusion or CashTokenFusion)
        if (want_autofuse and not self.is_autofusing(wallet)) or self.token_fusing.wants_password(wallet):
            def callback(password):
                if want_autofuse:
                    self.enable_autofusing(wallet, password)
                self.token_fusing.password_given(wallet, password)
                self.update_wallet_fusion_ui(wallet)
            d = PasswordDialog(wallet, _("Previously you had auto-fusion enabled on this wallet. If you would like to keep auto-fusing in the background, enter your password."),
                               callback_ok = callback, callback_cancel = lambda d: self.token_fusing.password_refused(wallet))
            d.show()
            self.widgets.add(d)

    @staticmethod
    def patch_utxo_list(utxo_list):
        if getattr(utxo_list, '_fusion_patched_', None) is not None:
            return
        header = utxo_list.headerItem()
        header_labels = [header.text(i) for i in range(header.columnCount())]
        header_labels.append(_("Fusion Status"))
        utxo_list.update_headers(header_labels)
        utxo_list._fusion_patched_ = header_labels[-1]  # save the text to be able to find the column later
        utxo_list.wallet.print_error("[fusion] Patched utxo_list")

    @staticmethod
    def find_utxo_list_fusion_column(utxo_list, *, just_column=False):
        label_text = getattr(utxo_list, '_fusion_patched_', None)
        if label_text is None:
            return
        header = utxo_list.headerItem()
        if just_column:
            # fast path, query just the column
            col_ct = header.columnCount()
            if not col_ct:
                return None
            # iterate in reverse (it's likely last)
            for i in range(col_ct - 1, -1, -1):
                if header.text(i) == label_text:
                    return i
        else:
            header_labels = [header.text(i) for i in range(header.columnCount())]
            col = len(header_labels) - 1
            # find the column, iterate in reverse since it's likely last
            for i, lbl in enumerate(reversed(header_labels)):
                if lbl == label_text:
                    col = len(header_labels) - 1 - i
                    break
            return col, header, header_labels

    @staticmethod
    def unpatch_utxo_list(utxo_list):
        tup = Plugin.find_utxo_list_fusion_column(utxo_list)
        if tup is None:
            return
        col, header, header_labels = tup
        del header_labels[col]
        utxo_list.update_headers(header_labels)
        delattr(utxo_list, '_fusion_patched_')
        utxo_list.wallet.print_error("[fusion] Unpatched utxo_list")

    @hook
    def utxo_list_item_setup(self, utxo_list, item, utxo, name):
        col = self.find_utxo_list_fusion_column(utxo_list, just_column=True)
        if col is None:
            return

        wallet = utxo_list.wallet
        frozenstring = item.data(0, utxo_list.DataRoles.frozen_flags) or ""
        item.setIcon(col, QIcon())
        if 's' in frozenstring:
            item.setText(col, _("SLP Token"))
            return
        if 't' in frozenstring:
            text, icon_kind, tooltip = token_qt.token_coin_status(self, wallet, utxo)
            item.setText(col, text)
            item.setToolTip(col, tooltip)
            if icon_kind is True:
                item.setIcon(col, icon_fusion_logo)
            elif icon_kind == 'partial':
                item.setIcon(col, icon_fusion_logo_gray)
            return

        fuse_depth = Conf(wallet).fuse_depth
        if self.is_fuz_coin(wallet, utxo, require_depth=fuse_depth-1):
            item.setText(col, _("Fused"))
            item.setIcon(col, icon_fusion_logo)
        elif fuse_depth > 1 and self.is_fuz_coin(wallet, utxo):
            count = self.get_coin_fuz_count(wallet, utxo, require_depth=fuse_depth-1)
            item.setText(col, _("Partial {count}/{total}").format(count=count, total=fuse_depth))
            item.setIcon(col, icon_fusion_logo_gray)
        elif self.is_fuz_address(wallet, utxo['address'], require_depth=fuse_depth-1):
            item.setText(col, _("Fuse Addr"))
            item.setIcon(col, icon_fusion_logo)
            item.setToolTip(col, _("This coin shares an address with a fused coin. Do not spend separately."))
        elif utxo['height'] <= 0:
            item.setText(col, _("Unconfirmed"))
        elif utxo['coinbase']:
            # we disallow coinbase coins unconditionally -- due to miner feedback (they don't like shuffling these)
            item.setText(col, _("Coinbase"))
        else:
            item.setText(col, _("Unfused"))

    @hook
    def spendable_coin_filter(self, window, coins):
        """ Invoked by the send tab to filter out coins that aren't fused if the wallet has
        'spend only fused coins' enabled. """
        if not coins or not hasattr(window, 'wallet'):
            return

        wallet = window.wallet
        # external_coins_addresses is only ever used if they are doing a sweep. in which case we always allow the coins
        # involved in the sweep
        external_coin_addresses = set()
        if hasattr(window, 'tx_external_keypairs'):
            for pubkey in window.tx_external_keypairs:
                a = Address.from_pubkey(pubkey)
                external_coin_addresses.add(a)

        try:
            if not Conf(wallet).spend_only_fused_coins or not self.wallet_can_fuse(wallet):
                return
        except Exception:
            coins[:] = [c for c in coins if c['address'] in external_coin_addresses]
            raise

        # we can ONLY spend fused coins + unfused living on a fused coin address
        fuz_adrs_seen = set()
        fuz_coins_seen = set()
        with wallet.lock:
            if (not hasattr(wallet, '_cashfusion_is_fuz_txid_cache')
                    or not hasattr(wallet, '_cashfusion_address_cache')):
                # Fail closed if wallet fusion caches are not initialized (preserve only external sweep coins).
                coins[:] = [c for c in coins if c['address'] in external_coin_addresses]
                return
            try:
                kept = []
                fuse_depth = Conf(wallet).fuse_depth
                confirmed_only = bool(window.config.get('confirmed_only', False))
                frozen_addrs = getattr(wallet, 'frozen_addresses', ())
                live_by_addr = {}
                for coin in coins:
                    if coin['address'] in external_coin_addresses:
                        # completely bypass this filter for external keypair dict
                        # which is only used for sweep dialog in send tab
                        kept.append(coin)
                        continue
                    adr = coin['address']
                    if adr in frozen_addrs:
                        continue
                    adr_utxos = live_by_addr.get(adr)
                    if adr_utxos is None:
                        adr_utxos = wallet.get_addr_utxo(adr)
                        live_by_addr[adr] = adr_utxos
                    cname = get_coin_name(coin)
                    live_coin = adr_utxos.get(cname)
                    if live_coin is None or live_coin.get('is_frozen_coin'):
                        continue
                    if confirmed_only and live_coin.get('height', 0) <= 0:
                        continue
                    is_fuz_adr = self.is_fuz_address(wallet, adr, require_depth=fuse_depth-1)
                    if is_fuz_adr:
                        fuz_adrs_seen.add(adr)
                    # we allow coins sitting on a fused address to be "spent as fused"
                    if self.is_fuz_coin(wallet, live_coin, require_depth=fuse_depth-1) or is_fuz_adr:
                        kept.append(live_coin)
                        fuz_coins_seen.add(cname)
                # Force co-spending of other coins sitting on a fuzed address
                for adr in fuz_adrs_seen:
                    adr_coins = live_by_addr[adr]
                    for name, adr_coin in adr_coins.items():
                        if (name not in fuz_coins_seen
                                and not adr_coin.get('is_frozen_coin')
                                and (not confirmed_only or adr_coin.get('height', 0) > 0)
                                and adr_coin.get('token_data') is None
                                and adr_coin.get('slp_token') is None
                                and not adr_coin.get('coinbase')):
                            kept.append(adr_coin)
                            fuz_coins_seen.add(name)
                coins[:] = kept
            except Exception:
                # run_hook swallows exceptions; clear non-external coins first so we never fail open.
                coins[:] = [c for c in coins if c['address'] in external_coin_addresses]
                raise

    @hook
    def not_enough_funds_extra(self, window) -> Optional[str]:
        """ Called by the Qt UI if there is a "not enough funds" error in the send tab """
        wallet = window.wallet
        if not self.wallet_can_fuse(wallet):
            return
        conf = Conf(wallet)
        if not conf.spend_only_fused_coins:
            return
        needs_fuz = [coin for coin in wallet.get_utxos(exclude_frozen=True, mature=True, exclude_tokens=True,
                                                       confirmed_only=bool(window.config.get('confirmed_only', False)))
                     if not self.is_fuz_coin(wallet, coin, require_depth=conf.fuse_depth-1)]
        total = sum(c['value'] for c in needs_fuz)
        n_coins = len(needs_fuz)
        if total and needs_fuz:
            return ngettext("{total_bch} in {n_coins} unfused coin",
                            "{total_bch} in {n_coins} unfused coins", n_coins).format(
                total_bch=window.format_amount(total) + ' ' + window.base_unit(),
                n_coins=n_coins
            )

    @hook
    def token_send_form_setup(self, form):
        """ The Send Tokens dialog: a "Send only fused tokens" checkbox for this dialog, which starts as
        "Spend only fused coins" of the send tab. """
        if not self.active or form.form_mode != form.FormMode.send or not self.wallet_can_fuse(form.wallet):
            return
        chk = QCheckBox(_("Send only fused tokens"))
        chk.setToolTip(_("Only tokens that have reached the selected fusion depth are available."
                         " BCH fees can use fused coins and other coins at the same addresses."
                         "\nDefaults to the Send tab's \"Spend only fused coins\" setting."))
        chk.setChecked(self.sends_only_fused(form))

        def on_chk(b):
            form._cashfusion_only_fused = b
            form.reload_utxos()
        chk.toggled.connect(on_chk)
        form.extra_plugin_controls_hbox.addWidget(chk)
        self.widgets.add(chk)

    def sends_only_fused(self, form):
        if not hasattr(form, '_cashfusion_only_fused'):
            form._cashfusion_only_fused = bool(form.form_mode == form.FormMode.send
                                               and self.wallet_can_fuse(form.wallet)
                                               and Conf(form.wallet).spend_only_fused_coins)
        return form._cashfusion_only_fused

    @hook
    def token_send_coin_filter(self, form, coins):
        """ The Send Tokens dialog's token and BCH coins: only fused ones while "Send only fused tokens" is
        checked. """
        if not self.active:
            return
        try:
            only_fused = self.sends_only_fused(form)
        except Exception:
            coins.clear()
            raise
        if only_fused:
            cfg = getattr(getattr(form, 'parent', None), 'config', None) or getattr(form, 'config', None)
            confirmed_only = bool(cfg.get('confirmed_only', False)) if cfg is not None else False
            self.keep_fused(form.wallet, coins, confirmed_only=confirmed_only)

    @hook
    def spendable_token_filter(self, window, utxos):
        """ The send tab's token coins: only fused ones with "Spend only fused coins" (its BCH coins go through
        spendable_coin_filter). """
        if not self.active:
            return
        wallet = window.wallet
        try:
            only_fused = bool(Conf(wallet).spend_only_fused_coins and self.wallet_can_fuse(wallet))
        except Exception:
            utxos.clear()
            raise
        if only_fused:
            cfg = getattr(window, 'config', None)
            confirmed_only = bool(cfg.get('confirmed_only', False)) if cfg is not None else False
            self.keep_fused(wallet, utxos, confirmed_only=confirmed_only)

    def keep_fused(self, wallet, coins, *, confirmed_only=False):
        """ Leaves in `coins` the fused ones: a token coin once fused to its CashTokenFusion depth, a BCH coin as
        "Spend only fused coins" takes it. Fails closed if caches are missing or classification/config raises. """
        with wallet.lock:
            if (not hasattr(wallet, '_cashfusion_is_fuz_txid_cache')
                    or not hasattr(wallet, '_cashfusion_address_cache')):
                coins.clear()
                return
            try:
                bch_depth = max(0, Conf(wallet).fuse_depth - 1)
                tok_depth = max(0, token_wallet.get_fuse_depth(wallet) - 1)
                frozen_addrs = getattr(wallet, 'frozen_addresses', ())
                live_by_addr = {}
                kept = []
                for coin in coins:
                    adr = coin.get('address')
                    if adr is None or adr in frozen_addrs:
                        continue
                    adr_utxos = live_by_addr.get(adr)
                    if adr_utxos is None:
                        adr_utxos = wallet.get_addr_utxo(adr)
                        live_by_addr[adr] = adr_utxos
                    live_coin = adr_utxos.get(get_coin_name(coin))
                    if live_coin is None or live_coin.get('is_frozen_coin'):
                        continue
                    if confirmed_only and live_coin.get('height', 0) <= 0:
                        continue
                    if live_coin.get('token_data') is not None:
                        if not live_coin['token_data'].has_nft() and self.is_fuz_coin(wallet, live_coin, require_depth=tok_depth):
                            kept.append(live_coin)
                    else:
                        if (self.is_fuz_coin(wallet, live_coin, require_depth=bch_depth)
                                or self.is_fuz_address(wallet, adr, require_depth=bch_depth)):
                            kept.append(live_coin)
                coins[:] = kept
            except Exception:
                coins.clear()
                raise

    @hook
    def token_send_not_enough_funds_extra(self, form) -> Optional[str]:
        """ Explain unfused token or BCH coins excluded by "Send only fused tokens" on "Not enough funds". """
        if not self.active or not self.sends_only_fused(form):
            return
        window = form.parent
        # Diagnose token shortages from the exact same live candidate population
        # used by SendTokenForm.make_token_send_spec so candidate sources cannot diverge.
        kept_live = form.live_token_utxos(apply_plugin_filter=True)
        kept_live_names = {form.get_outpoint_longname(u) for u in kept_live}
        live_totals = {}
        for u in kept_live:
            td = u.get('token_data')
            if td is not None and td.amount > 0:
                tid = td.id_hex
                live_totals[tid] = live_totals.get(tid, 0) + td.amount
        short_tids = {tid for tid, req in form.token_fungible_to_spend.items()
                      if req > live_totals.get(tid, 0)}
        missing_nfts = {name for names in getattr(form, 'token_nfts_selected', {}).values()
                        for name in names if name not in kept_live_names}
        if short_tids or missing_nfts:
            all_eligible = form.live_token_utxos(apply_plugin_filter=False, source=form.all_token_utxos)
            kept_all = list(all_eligible)
            self.token_send_coin_filter(form, kept_all)
            kept_all_names = {form.get_outpoint_longname(u) for u in kept_all}
            left_tok = sum(1 for u in all_eligible
                           if form.get_outpoint_longname(u) not in kept_all_names
                           and (form.get_outpoint_longname(u) in missing_nfts
                                or (u.get('token_data') is not None
                                    and u['token_data'].amount > 0
                                    and u['token_data'].id_hex in short_tids)))
            if left_tok:
                return ngettext("{n_coins} unfused token coin left out",
                                "{n_coins} unfused token coins left out", left_tok).format(n_coins=left_tok)
            return None
        coins = form.wallet.get_spendable_coins(None, window.config)
        kept = list(coins)
        self.token_send_coin_filter(form, kept)
        kept = {(c['prevout_hash'], c['prevout_n']) for c in kept}
        left_out = [c for c in coins if (c['prevout_hash'], c['prevout_n']) not in kept]
        if left_out:
            return ngettext("{total_bch} in {n_coins} unfused coin left out",
                            "{total_bch} in {n_coins} unfused coins left out", len(left_out)).format(
                total_bch=window.format_amount(sum(c['value'] for c in left_out)) + ' ' + window.base_unit(),
                n_coins=len(left_out))

    @hook
    def on_close_window(self, window):
        self.unpatch_utxo_list(window.utxo_list)
        # Invoked when closing wallet or entire application
        # Also called by on_close, above.
        wallet = window.wallet

        fusions = self.remove_wallet(wallet)
        if not fusions:
            return

        for f in fusions:
            f.stop('Closing wallet')

        # Soft-stop background fuse if running.
        # We avoid doing a hard disconnect in the middle of a fusion round.
        # TODO: only do a gentler 'stop-if-waiting' and have a "STOP SOONER"
        # button on the waiting dialog for the less patient users.
        def task():
            for f in fusions:
                f.join()
        d = WaitingDialog(window.top_level_window(), _('Shutting down active CashFusions (may take a minute to finish)'), task)
        d.exec_()

    @hook
    def on_new_password(self, window, old, new):
        wallet = window.wallet
        self.token_fusing.new_password(wallet, new)
        if self.is_autofusing(wallet):
            try:
                self.enable_autofusing(wallet, new)
                self.print_error(wallet, "updated autofusion password")
            except InvalidPassword:
                self.disable_autofusing(wallet)
                self.print_error(wallet, "disabled autofusion due to incorrect password - BUG")

    def show_util_window(self, ):
        if self.fusions_win is None:
            # keep a singleton around
            self.fusions_win = FusionsWindow(self)
            self.widgets.add(self.fusions_win)
        self.fusions_win.show()
        self.fusions_win.raise_()

    def requires_settings(self):
        # called from main_window.py internal_plugins_dialog
        return True
    def settings_widget(self, window):
        # called from main_window.py internal_plugins_dialog
        btn = QPushButton(_('Settings'))
        btn.clicked.connect(self.show_settings_dialog)
        return btn

    def show_settings_dialog(self):
        self.gui.show_network_dialog(None, jumpto='fusion')

    @hook
    def on_network_dialog(self, network_dialog):
        if self.weak_settings_tab and self.weak_settings_tab():
            return  # already exists
        settings_tab = SettingsWidget(self)
        self.server_status_changed_signal.connect(settings_tab.update_server_error)
        tabs = network_dialog.nlayout.tabs
        tabs.addTab(settings_tab, icon_fusion_logo, _('CashFusion'))
        self.widgets.add(settings_tab)
        self.weak_settings_tab = weakref.ref(settings_tab)

    @hook
    def on_network_dialog_jumpto(self, nlayout, location):
        settings_tab = self.weak_settings_tab and self.weak_settings_tab()
        if settings_tab and location in ('fusion', 'cashfusion'):
            nlayout.tabs.setCurrentWidget(settings_tab)
            return True

    def update_coins_ui(self, wallet):
        ''' Overrides super, the Fusion thread calls this in its thread context
        to indicate it froze/unfroze some coins. We must update the coins tab,
        but only in the main thread.'''
        def update_coins_tab(wallet):
            strong_window = wallet and wallet.weak_window and wallet.weak_window()
            if strong_window:
                strong_window.utxo_list.update()  # this is rate_limited so it's ok to call it many times in rapid succession.
                if hasattr(strong_window, 'update_sent_token_combobox'):
                    strong_window.update_sent_token_combobox()
                send_form = getattr(strong_window, '_send_token_form', None)
                if send_form is not None:
                    try:
                        if send_form.form_mode == send_form.FormMode.send and send_form.isVisible():
                            send_form.reload_utxos()
                    except RuntimeError:
                        pass

        do_in_main_thread(update_coins_tab, wallet)

    def notify_server_status(self, b, tup):
        ''' Reimplemented from super '''
        super().notify_server_status(b, tup)
        status_tup = (b, tup)
        if self.last_server_status != status_tup:
            self.last_server_status = status_tup
            self.server_status_changed_signal.emit(b, tup)

    def get_server_error(self) -> tuple:
        ''' Returns a 2-tuple of strings for the last server error, or None
        if there is no extant server error. '''
        if not self.last_server_status[0]:
            return self.last_server_status[1]

    @classmethod
    def window_for_wallet(cls, wallet):
        ''' Convenience: Given a wallet instance, derefernces the weak_window
        attribute of the wallet and returns a strong reference to the window.
        May return None if the window is gone (deallocated).  '''
        assert isinstance(wallet, Abstract_Wallet)
        return (wallet.weak_window and wallet.weak_window()) or None

    @classmethod
    def get_suitable_dialog_window_parent(cls, wallet_or_window):
        ''' Convenience: Given a wallet or a window instance, return a suitable
        'top level window' parent to use for dialog boxes. '''
        if isinstance(wallet_or_window, Abstract_Wallet):
            wallet = wallet_or_window
            window = cls.window_for_wallet(wallet)
            return (window and window.top_level_window()) or None
        elif isinstance(wallet_or_window, ElectrumWindow):
            window = wallet_or_window
            return window.top_level_window()
        else:
            raise TypeError(f"Expected a wallet or a window instance, instead got {type(wallet_or_window)}")

    @classmethod
    def get_cached_pw(cls, wallet):
        ''' Will return a tuple: (bool, password) for the given wallet.  The
        boolean is whether the wallet is password protected and the second
        item is the cached password, if it's known, otherwise None if it is not
        known.  If the wallet has no password protection the tuple is always
        (False, None). '''
        if not wallet.has_password():
            return False, None
        window = cls.window_for_wallet(wallet)
        if not window:
            raise RuntimeError(f'Wallet {wallet.diagnostic_name()} lacks a valid ElectrumWindow instance!')
        pw = window.gui_object.get_cached_password(wallet)
        if pw is not None:
            try:
                wallet.check_password(pw)
            except InvalidPassword:
                pw = None
        return True, pw

    @classmethod
    def cache_pw(cls, wallet, password):
        window = cls.window_for_wallet(wallet)
        if window:
            window.gui_object.cache_password(wallet, password)

    def enable_autofusing(self, wallet, password):
        """ Overrides super, if super successfully turns on autofusing, kicks
        off the timer to check that Tor is working. """
        super().enable_autofusing(wallet, password)
        if self.is_autofusing(wallet):
            # ok, autofuse enable success -- kick of the timer task to check if
            # Tor is good
            do_in_main_thread(self._maybe_prompt_user_if_they_want_integrated_tor_if_no_tor_found, wallet)

    def maybe_prompt_tor_for_tokens(self, wallet):
        if self.token_fusing.is_autofusing(wallet):
            srv = self.token_fusing.get_server()
            if srv is not None and not token_wallet.is_local_host(srv[0]):
                do_in_main_thread(self._maybe_prompt_user_if_they_want_integrated_tor_if_no_tor_found, wallet)

    def prompt_password(self, wallet, message):
        has_pw, password = Plugin.get_cached_pw(wallet)
        if has_pw and password is None:
            pd = PasswordDialog(wallet, message)
            self.widgets.add(pd)
            password = pd.run()
            del pd
            if password is None or not self.active:
                return False, None
        return True, password

    def _confirm_stop_running(self, wallet, running, parent=None):
        if not running:
            return
        p = parent or Plugin.get_suitable_dialog_window_parent(wallet)
        res = QMessageBox.question(
            p, _("Disabling automatic Cash Fusions"),
            _("New automatic fusions will not be started, but you have {num} currently in progress."
              " Would you like to signal them to stop?").format(num=len(running)))
        if res == QMessageBox.Yes:
            for f in running:
                f.stop('Stop requested by user')

    def update_wallet_fusion_ui(self, wallet, *, clear_paused=False):
        window = self.window_for_wallet(wallet)
        button = window and getattr(window, '_cashfusion_button', None) and window._cashfusion_button()
        if button and isinstance(button, FusionButton):
            try:
                if clear_paused:
                    button._paused_targets = None
                button.update_state()
            except RuntimeError:
                pass
        win = getattr(wallet, '_cashfusion_settings_window', None)
        if win is not None:
            try:
                win._sync_autofuse_controls()
                win.token_wallet_box.sync_status()
            except RuntimeError:
                pass

    def _try_enable(self, target, wallet, password, *, after=None):
        try:
            target.enable_autofusing(wallet, password)
        except InvalidPassword:
            return False
        if after is not None:
            after(wallet)
        return True

    def _set_autofuse(self, target, wallet, enable, prompt, *, parent=None, clear_paused=True, after=None):
        changed = False
        if enable:
            if not target.is_autofusing(wallet):
                ok, password = self.prompt_password(wallet, prompt)
                if ok:
                    changed = self._try_enable(target, wallet, password, after=after)
        else:
            was_on = target.is_autofusing(wallet)
            running = target.disable_autofusing(wallet)
            changed = was_on or bool(running)
            self._confirm_stop_running(wallet, running, parent=parent)
        self.update_wallet_fusion_ui(wallet, clear_paused=(clear_paused and changed))
        return target.is_autofusing(wallet)

    def set_bch_autofuse(self, wallet, enable, *, parent=None, clear_paused=True):
        return self._set_autofuse(
            self, wallet, enable,
            _("To perform auto-fusion in the background, please enter your password."),
            parent=parent, clear_paused=clear_paused)

    def set_token_autofuse(self, wallet, enable, *, parent=None, clear_paused=True):
        return self._set_autofuse(
            self.token_fusing, wallet, enable,
            _("To fuse tokens in the background, please enter your password."),
            parent=parent, clear_paused=clear_paused, after=self.maybe_prompt_tor_for_tokens)

    _integrated_tor_timer = None
    def _maybe_prompt_user_if_they_want_integrated_tor_if_no_tor_found(self, wallet):
        if self._integrated_tor_timer:
            # timer already active or already prompted user
            return
        weak_self = weakref.ref(self)
        weak_window = wallet.weak_window
        if not weak_window or not weak_window():
            # Something's wrong -- no window for wallet
            return;
        def chk_tor_ok():
            self = weak_self()
            if not self:
                return
            self._integrated_tor_timer = None  # kill QTimer reference
            window = weak_window()
            if window and self.active and self.gui and self.gui.windows and self.tor_port_good is None:
                network = self.gui.daemon.network
                if network and network.tor_controller.is_available() and not network.tor_controller.is_enabled():
                    icon_pm = icon_fusion_logo.pixmap(32)
                    answer = window.question(
                        _('CashFusion requires Tor to operate anonymously. Would'
                          ' you like to enable the Tor client now?'),
                        icon = icon_pm,
                        title = _("Tor Required"),
                        parent = None,
                        app_modal = True,
                        rich_text = True,
                        defaultButton = QMessageBox.Yes
                    )
                    if answer:
                        def on_status(controller):
                            try: network.tor_controller.status_changed.remove(on_status)  # remove the callback immediately
                            except ValueError: pass
                            if controller.status == controller.Status.STARTED:
                                buttons = [ _('Settings...'), _('Ok') ]
                                index = window.show_message(
                                    _('The Tor client has been successfully started.'),
                                    detail_text = (
                                        _("The Tor client can be stopped at any time from the Network Settings -> Proxy Tab"
                                          ", however CashFusion does require Tor in order to operate correctly.")
                                    ),
                                    icon = icon_pm,
                                    rich_text = True,
                                    buttons = buttons,
                                    defaultButton = buttons[1],
                                    escapeButton = buttons[1]
                                )
                                if index == 0:
                                    # They want to go to "Settings..." so send
                                    # them to the Tor settings (in Proxy tab)
                                    self.gui.show_network_dialog(window, jumpto='tor')
                            else:
                                controller.set_enabled(False)  # latch it back to False so we may prompt them again in the future
                                window.show_error(_('There was an error starting the Tor client'))
                        network.tor_controller.status_changed.append(on_status)
                        network.tor_controller.set_enabled(True)
        self._integrated_tor_timer = t = QTimer()
        # if in 5 seconds no tor port, ask user if they want to enable the Tor
        t.timeout.connect(chk_tor_ok)
        t.setSingleShot(True)
        t.start(2500)

    @hook
    def history_list_filter(self, history_list, h_item, label):
        # NB: 'h_item' might be None due to performance reasons
        if self._hide_history_txs:
            return bool(label.startswith(("CashFusion ", "CashTokenFusion ")))  # not translated for performance reasons
        return None

    @hook
    def history_list_context_menu_setup(self, history_list, menu, item, tx_hash):
        # NB: We unconditionally create this menu if the plugin is loaded because
        # it's possible for any wallet, even a watching-only wallet to have
        # fusion tx's with the correct labels (if the user uses has imported labels).
        menu.addSeparator()
        def action_callback():
            self._hide_history_txs = not self._hide_history_txs
            Global(self.config).hide_history_txs = self._hide_history_txs
            action.setChecked(self._hide_history_txs)
            if self._hide_history_txs:
                tip = _("Fusion transactions are now hidden")
            else:
                tip = _("Fusion transactions are now shown")
            QToolTip.showText(QCursor.pos(), tip, history_list)
            history_list.update() # unconditionally update this history list as it may be embedded in the address_detail window and not a global history list..
            for w in self.gui.windows:
                # Need to update all the other open windows.
                # Note: We still miss any other open windows' address-detail
                #       history lists with this.. but that's ok as most of the
                #       time it won't be noticed by people and actually
                #       finding all those windows would just make this code
                #       less maintainable.
                if history_list is not w.history_list:  # check if not already updated above
                    w.history_list.update()
        action = menu.addAction(_("Hide CashFusions"), action_callback)
        action.setCheckable(True)
        action.setChecked(self._hide_history_txs)


class PasswordDialog(WindowModalDialog):
    """ Slightly fancier password dialog -- can be used non-modal (asynchronous) and has internal password checking.
    To run non-modally, use .show with the callbacks; to run modally, use .run. """
    def __init__(self, wallet, message, callback_ok = None, callback_cancel = None):
        parent = Plugin.get_suitable_dialog_window_parent(wallet)
        super().__init__(parent=parent, title=_("Enter Password"))
        self.setWindowIcon(icon_fusion_logo)
        self.wallet = wallet
        self.callback_ok = callback_ok
        self.callback_cancel = callback_cancel
        self.password = None

        vbox = QVBoxLayout(self)
        self.msglabel = QLabel(message)
        self.msglabel.setWordWrap(True)
        self.msglabel.setMinimumWidth(250)
        self.msglabel.setSizePolicy(QSizePolicy.MinimumExpanding, QSizePolicy.Expanding)
        hbox = QHBoxLayout()
        iconlabel = QLabel(); iconlabel.setPixmap(icon_fusion_logo.pixmap(32))
        hbox.addWidget(iconlabel)
        hbox.addWidget(self.msglabel, 1, Qt.AlignLeft|Qt.AlignVCenter)
        cmargins = hbox.contentsMargins(); cmargins.setBottom(10); hbox.setContentsMargins(cmargins)  # pad the bottom a bit
        vbox.addLayout(hbox, 1)
        self.pwle = QLineEdit()
        self.pwle.setEchoMode(2)
        grid_for_hook_api = QGridLayout()
        grid_for_hook_api.setContentsMargins(0,0,0,0)
        grid_for_hook_api.addWidget(self.pwle, 0, 0)
        run_hook('password_dialog', self.pwle, grid_for_hook_api, 0)  # this is for the virtual keyboard plugin
        vbox.addLayout(grid_for_hook_api)
        self.badpass_msg = "<i>" + _("Incorrect password entered. Please try again.") + "</i>"

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(CancelButton(self))
        okbutton = OkButton(self)
        okbutton.clicked.disconnect()
        okbutton.clicked.connect(self.pw_entered)
        buttons.addWidget(okbutton)
        vbox.addLayout(buttons)

    def _on_pw_ok(self, password):
        self.password = password
        Plugin.cache_pw(self.wallet, password)  # to remember it for a time so as to not keep bugging the user
        self.accept()
        if self.callback_ok:
            self.callback_ok(password)

    def _chk_pass(self, password):
        pw_ok = not self.wallet.has_password()
        if not pw_ok:
            try:
                self.wallet.check_password(password)
                pw_ok = True
            except InvalidPassword:
                pass
        return pw_ok

    def pw_entered(self, ):
        password = self.pwle.text()
        if self._chk_pass(password):
            self._on_pw_ok(password)
        else:
            self.msglabel.setText(self.badpass_msg)
            self.pwle.clear()
            self.pwle.setFocus()

    def closeEvent(self, event):
        ''' This happens if .run() is called, then dialog is closed. '''
        super().closeEvent(event)
        if event.isAccepted():
            self._close_hide_common()

    def hideEvent(self, event):
        ''' This happens if .show() is called, then dialog is closed. '''
        super().hideEvent(event)
        if event.isAccepted():
            self._close_hide_common()

    def _close_hide_common(self):
        if not self.result() and self.callback_cancel:
            self.callback_cancel(self)
        self.setParent(None)
        self.deleteLater()

    def run(self):
        self.exec_()
        return self.password


class DisabledFusionButton(StatusBarButton):
    def __init__(self, wallet, message):
        super().__init__(icon_fusion_logo_gray, 'Fusion', self.show_message)
        self.wallet = wallet
        self.message = message
        self.setToolTip(_("CashFusion (disabled)"))

    def show_message(self):
        QMessageBox.information(Plugin.get_suitable_dialog_window_parent(self.wallet),
                                _("CashFusion is disabled"), self.message)

class FusionButton(StatusBarButton):
    def __init__(self, plugin, wallet):
        super().__init__(QIcon(), 'Fusion', self.toggle_autofuse)

        self.plugin = plugin
        self.wallet = wallet

        self.server_error : tuple = None
        self._paused_targets = None

        self.icon_autofusing_on = icon_fusion_logo
        self.icon_autofusing_off = icon_fusion_logo_gray
        self.icon_fusing_problem = self.style().standardIcon(QStyle.SP_MessageBoxWarning)

        self.action_toggle_bch = QAction(_("Auto-Fuse BCH"), self)
        self.action_toggle_bch.setCheckable(True)
        self.action_toggle_bch.triggered.connect(self.toggle_bch_autofuse)
        self.action_toggle = self.action_toggle_bch
        self.action_toggle_tokens = QAction(_("Auto-Fuse CashTokens"), self)
        self.action_toggle_tokens.setCheckable(True)
        self.action_toggle_tokens.triggered.connect(self.toggle_token_autofuse)
        action_separator1 = QAction(self); action_separator1.setSeparator(True)
        action_wsettings = QAction(_("Wallet Fusion Settings..."), self)
        action_wsettings.triggered.connect(self.show_wallet_settings)
        action_settings = QAction(_("Server Settings..."), self)
        action_settings.triggered.connect(self.plugin.show_settings_dialog)
        action_separator2 = QAction(self); action_separator2.setSeparator(True)
        action_util = QAction(_("Fusions..."), self)
        action_util.triggered.connect(self.plugin.show_util_window)

        self.addActions([self.action_toggle_bch, self.action_toggle_tokens, action_separator1,
                         action_wsettings, action_settings,
                         action_separator2, action_util])

        self.setContextMenuPolicy(Qt.ActionsContextMenu)

        self.update_state()

    def update_state(self):
        bch = self.plugin.is_autofusing(self.wallet)
        tokens = self.plugin.token_fusing.is_autofusing(self.wallet)
        self.action_toggle_bch.setChecked(bch)
        self.action_toggle_tokens.setChecked(tokens)
        state_copy = {
            (True, True): (
                _('CashFusion is fusing BCH and CashTokens in the background for this wallet'),
                _('CashFusion Auto-fusion (BCH & CashTokens) - Enabled')),
            (True, False): (
                _('CashFusion is fusing BCH in the background for this wallet'),
                _('CashFusion Auto-fusion (BCH) - Enabled')),
            (False, True): (
                _('CashFusion is fusing CashTokens in the background for this wallet'),
                _('CashFusion Auto-fusion (CashTokens) - Enabled')),
            (False, False): (
                _('Auto-fusion is paused for this wallet (click to enable)'),
                _('CashFusion Auto-fusion - Disabled (click to enable)')),
        }
        tip, status = state_copy[(bch, tokens)]
        self.setIcon(self.icon_autofusing_on if (bch or tokens) else self.icon_autofusing_off)
        if self.server_error:
            tip = status = _('CashFusion') + ": " + ', '.join(self.server_error)
        self.setToolTip(tip)
        self.setStatusTip(status)

    def paintEvent(self, event):
        super().paintEvent(event)
        if event.isAccepted() and self.server_error:
            # draw error overlay if we are in an error state
            p = QPainter(self)
            try:
                p.setClipRegion(event.region())
                r = self.rect()
                r -= QMargins(4,6,4,6)
                r.moveCenter(r.center() + QPoint(4,4))
                p.drawImage(r, image_red_exclamation)
            finally:
                # paranoia. The above never raises but.. if it does.. PyQt will
                # crash hard if we don't end the QPainter properly before
                # returning.
                p.end()
                del p

    def toggle_bch_autofuse(self):
        self.plugin.set_bch_autofuse(self.wallet, not self.plugin.is_autofusing(self.wallet), clear_paused=True)

    def toggle_token_autofuse(self):
        self.plugin.set_token_autofuse(self.wallet, not self.plugin.token_fusing.is_autofusing(self.wallet),
                                       clear_paused=True)

    def toggle_autofuse(self):
        plugin = self.plugin
        bch = plugin.is_autofusing(self.wallet)
        tokens = plugin.token_fusing.is_autofusing(self.wallet)
        if bch or tokens:
            self._paused_targets = (bch, tokens)
            running = []
            if bch:
                running.extend(plugin.disable_autofusing(self.wallet))
            if tokens:
                running.extend(plugin.token_fusing.disable_autofusing(self.wallet))
            plugin._confirm_stop_running(self.wallet, running)
            plugin.update_wallet_fusion_ui(self.wallet, clear_paused=False)
            return
        want_bch, want_tokens = self._paused_targets or (True, False)
        ok, password = plugin.prompt_password(
            self.wallet, _("To perform auto-fusion in the background, please enter your password."))
        if not ok:
            self.update_state()
            return
        any_enabled = False
        if want_bch:
            any_enabled = plugin._try_enable(plugin, self.wallet, password) or any_enabled
        if want_tokens:
            any_enabled = plugin._try_enable(plugin.token_fusing, self.wallet, password,
                                             after=plugin.maybe_prompt_tor_for_tokens) or any_enabled
        plugin.update_wallet_fusion_ui(self.wallet, clear_paused=any_enabled)

    def show_wallet_settings(self):
        win = getattr(self.wallet, '_cashfusion_settings_window', None)
        if not win:
            win = WalletSettingsDialog(Plugin.get_suitable_dialog_window_parent(self.wallet),
                                       self.plugin, self.wallet)
            self.plugin.widgets.add(win)  # ensures if plugin is unloaded while dialog is up, that the dialog will be killed.
        win.show()
        win.raise_()

    def update_server_error(self):
        tup = self.plugin.get_server_error()
        changed = tup != self.server_error
        if not changed:
            return
        self.server_error = tup
        name = "CashFusionError;" + str(id(self))  # make sure name is unique per FusionButton widget
        if self.server_error:
            weak_plugin = weakref.ref(self.plugin)
            def onClick():
                KillPopupLabel(name)
                plugin = weak_plugin()
                if plugin:
                    plugin.show_settings_dialog()
            ShowPopupLabel(name = name,
                           text="<center><b>{}</b><br><small>{}</small></center>".format(_("Server Error"),_("Click this popup to resolve")),
                           target=self,
                           timeout=20000, onClick=onClick, onRightClick=onClick,
                           dark_mode = ColorScheme.dark_scheme)
        else:
            KillPopupLabel(name)

        self.update()  # causes a repaint

        window = self.wallet.weak_window and self.wallet.weak_window()
        if window:
            window.print_error("CashFusion server_error is now {}".format(self.server_error))
            oldTip = self.statusTip()
            self.update_state()
            newTip = self.statusTip()
            if newTip != oldTip:
                window.statusBar().showMessage(newTip, 7500)


class SettingsWidget(QWidget):
    torscanthread = None
    torscanthread_update = pyqtSignal(object)

    def __init__(self, plugin, parent=None):
        super().__init__(parent)
        self.plugin = plugin
        self.torscanthread_ping = threading.Event()
        self.torscanthread_update.connect(self.torport_update)

        main_layout = QVBoxLayout(self)

        box = QGroupBox(_("Network"))
        main_layout.addWidget(box, 0, Qt.AlignTop | Qt.AlignHCenter)
        slayout = QVBoxLayout(box)

        grid = QGridLayout() ; slayout.addLayout(grid)

        grid.addWidget(QLabel(_("Server")), 0, 0)
        hbox = QHBoxLayout(); grid.addLayout(hbox, 0, 1)
        self.combo_server_host = QComboBox()
        self.combo_server_host.setEditable(True)
        self.combo_server_host.setInsertPolicy(QComboBox.NoInsert)
        self.combo_server_host.setCompleter(None)
        self.combo_server_host.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.combo_server_host.activated.connect(self.combo_server_activated)
        self.combo_server_host.lineEdit().textEdited.connect(self.user_changed_server)
        self.combo_server_host.addItems([f'{s[0]} ({s[1]}{" - ssl" if s[2] else ""})' for s in Global.Defaults.ServerList])
        hbox.addWidget(self.combo_server_host)
        hbox.addWidget(QLabel(_("P:")))
        self.le_server_port = QLineEdit()
        self.le_server_port.setMaximumWidth(50)
        self.le_server_port.setValidator(PortValidator(self.le_server_port))
        self.le_server_port.textEdited.connect(self.user_changed_server)

        hbox.addWidget(self.le_server_port)
        self.cb_server_ssl = QCheckBox(_('SSL'))
        self.cb_server_ssl.clicked.connect(self.user_changed_server)
        hbox.addWidget(self.cb_server_ssl)

        self.server_error_label = QLabel()
        self.server_error_label.setAlignment(Qt.AlignTop|Qt.AlignJustify)
        grid.addWidget(self.server_error_label, 1, 0, 1, -1)

        grid.addWidget(QLabel(_("Tor")), 2, 0)
        hbox = QHBoxLayout(); grid.addLayout(hbox, 2, 1)
        self.le_tor_host = QLineEdit('localhost')
        self.le_tor_host.textEdited.connect(self.user_edit_torhost)
        hbox.addWidget(self.le_tor_host)
        hbox.addWidget(QLabel(_("P:")))
        self.le_tor_port = QLineEdit()
        self.le_tor_port.setMaximumWidth(50)
        self.le_tor_port.setValidator(UserPortValidator(self.le_tor_port))
        self.le_tor_port.textEdited.connect(self.user_edit_torport)
        hbox.addWidget(self.le_tor_port)
        self.l_tor_status = QLabel()
        hbox.addWidget(self.l_tor_status)
        self.b_tor_refresh = QPushButton()
        self.b_tor_refresh.clicked.connect(self.torscanthread_ping.set)
        self.b_tor_refresh.setIcon(self.style().standardIcon(QStyle.SP_BrowserReload))
        self.b_tor_refresh.setDefault(False); self.b_tor_refresh.setAutoDefault(False)
        hbox.addWidget(self.b_tor_refresh)
        self.cb_tor_auto = QCheckBox(_('Autodetect'))
        self.cb_tor_auto.clicked.connect(self.cb_tor_auto_clicked)
        hbox.addWidget(self.cb_tor_auto)

        # the server for fusing tokens (token_qt.py), in a column with the box above so that the two are equally
        # wide
        self.token_server_box = token_qt.TokenServerBox(self.plugin)
        column = QWidget()
        column_layout = QVBoxLayout(column)
        column_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.removeWidget(box)
        column_layout.addWidget(box)
        column_layout.addWidget(self.token_server_box)
        main_layout.addWidget(column, 0, Qt.AlignTop | Qt.AlignHCenter)

        btn = QPushButton(_("Fusions...")); btn.setDefault(False); btn.setAutoDefault(False)
        btn.clicked.connect(self.plugin.show_util_window)
        buts = Buttons(btn)
        buts.setAlignment(Qt.AlignRight | Qt.AlignTop)
        main_layout.addLayout(buts)

        main_layout.addStretch(1)
        self.stretch_item_index = main_layout.count()-1


        self.server_widget = ServerWidget(self.plugin)
        self.server_widget.layout().setContentsMargins(0,0,0,0)
        main_layout.addWidget(self.server_widget)
        self.timer_server_widget_visibility = QTimer(self.server_widget)
        self.timer_server_widget_visibility.setSingleShot(False)
        self.timer_server_widget_visibility.timeout.connect(self.update_server_widget_visibility)

        self.server_widget_index = main_layout.count()-1

        self.pm_good_proxy = QIcon(":icons/status_connected_proxy.svg").pixmap(24)
        self.pm_bad_proxy = QIcon(":icons/status_disconnected.svg").pixmap(24)

    def update_server(self):
        # called initially / when config changes
        host, port, ssl = self.plugin.get_server()
        try: # see if it's in default list, if so we can set it ...
            index = Global.Defaults.ServerList.index((host,port,ssl))
        except ValueError: # not in list
            index = -1
        self.combo_server_host.setCurrentIndex(index)
        self.combo_server_host.setEditText(host)
        self.le_server_port.setText(str(port))
        self.cb_server_ssl.setChecked(ssl)

    def update_server_error(self):
        errtup = self.plugin.get_server_error()
        self.server_error_label.setHidden(errtup is None)
        if errtup:
            color = ColorScheme.RED.get_html()
            self.server_error_label.setText(f'<b>{errtup[0]}:</b> <font color="{color}"><i>{errtup[1]}</i></font>')


    def combo_server_activated(self, index):
        # only triggered when user selects a combo item
        self.plugin.set_server(*Global.Defaults.ServerList[index])
        self.update_server()

    def user_changed_server(self, *args):
        # user edited the host / port / ssl
        host = self.combo_server_host.currentText()
        try:
            port = int(self.le_server_port.text())
        except ValueError:
            port = 0
        ssl = self.cb_server_ssl.isChecked()
        self.plugin.set_server(host, port, ssl)

    def update_tor(self,):
        # called on init an switch of auto
        autoport = self.plugin.has_auto_torport()
        host = self.plugin.get_torhost()
        port = self.plugin.get_torport()
        self.l_tor_status.clear()
        self.torport_update(port)
        self.cb_tor_auto.setChecked(autoport)
        self.le_tor_host.setEnabled(not autoport)
        self.le_tor_host.setText(str(host))
        self.le_tor_port.setEnabled(not autoport)
        if not autoport:
            self.le_tor_port.setText(str(port))

    def torport_update(self, goodport):
        # signalled from the tor checker thread
        autoport = self.plugin.has_auto_torport()
        port = self.plugin.get_torport()
        if autoport:
            sport = '?' if port is None else str(port)
            self.le_tor_port.setText(sport)
        if goodport is None:
            self.l_tor_status.setPixmap(self.pm_bad_proxy)
            if autoport:
                self.l_tor_status.setToolTip(_('Cannot find a Tor proxy on ports %(ports)s.')%dict(ports=TOR_PORTS))
            else:
                self.l_tor_status.setToolTip(_('Cannot find a Tor proxy on port %(port)d.')%dict(port=port))
        else:
            self.l_tor_status.setToolTip(_('Found a valid Tor proxy on this port.'))
            self.l_tor_status.setPixmap(self.pm_good_proxy)

    def user_edit_torhost(self, host):
        self.plugin.set_torhost(host)
        self.torscanthread_ping.set()

    def user_edit_torport(self, sport):
        try:
            port = int(sport)
        except ValueError:
            return
        self.plugin.set_torport(port)
        self.torscanthread_ping.set()

    def cb_tor_auto_clicked(self, state):
        self.plugin.set_torport('auto' if state else 'manual')
        port = self.plugin.get_torport()
        if port is not None:
            self.le_tor_port.setText(str(port))
        self.torscanthread_ping.set()
        self.update_tor()

    def refresh(self):
        self.update_server()
        self.token_server_box.update_server()
        self.update_tor()
        self.update_server_widget_visibility()
        self.update_server_error()

    def update_server_widget_visibility(self):
        if not self.server_widget.is_server_running():
            self.server_widget.setHidden(True)
            self.layout().setStretch(self.stretch_item_index, 1)
            self.layout().setStretch(self.server_widget_index, 0)
        else:
            self.server_widget.setHidden(False)
            self.layout().setStretch(self.stretch_item_index, 0)
            self.layout().setStretch(self.server_widget_index, 1)

    def showEvent(self, event):
        super().showEvent(event)
        if not event.isAccepted():
            return
        self.refresh()
        self.timer_server_widget_visibility.start(2000)
        if self.torscanthread is None:
            self.torscanthread = threading.Thread(name='Fusion-scan_torport_settings', target=self.scan_torport_loop)
            self.torscanthread.daemon = True
            self.torscanthread_stopping = False
            self.torscanthread.start()

    def _hide_close_common(self):
        self.timer_server_widget_visibility.stop()
        self.torscanthread_stopping = True
        self.torscanthread_ping.set()
        self.torscanthread = None

    def closeEvent(self, event):
        super().closeEvent(event)
        if not event.isAccepted():
            return
        self._hide_close_common()

    def hideEvent(self, event):
        super().hideEvent(event)
        if not event.isAccepted():
            return
        self._hide_close_common()

    def scan_torport_loop(self, ):
        while not self.torscanthread_stopping:
            goodport = self.plugin.scan_torport()
            self.torscanthread_update.emit(goodport)
            self.torscanthread_ping.wait(10)
            self.torscanthread_ping.clear()


class WalletSettingsDialog(WindowModalDialog):
    GUI_DEFAULT_FUSE_DEPTH = 3  # This what the fuse depth spinbox defaults to, if checked (on new installs)

    def __init__(self, parent, plugin, wallet):
        super().__init__(parent=parent, title=_("CashFusion - Wallet Settings"))
        self.setWindowIcon(icon_fusion_logo)
        self.plugin = plugin
        self.wallet = wallet
        self.conf = Conf(self.wallet)

        self.idx2confkey = dict()   # int -> 'normal', 'consolidate', etc..
        self.confkey2idx = dict()   # str 'normal', 'consolidate', etc -> int

        assert not hasattr(self.wallet, '_cashfusion_settings_window')
        main_window = self.wallet.weak_window()
        assert main_window
        self.wallet._cashfusion_settings_window = self

        main_layout = QVBoxLayout(self)

        self.gb_autofuse = gb = QGroupBox(_("Auto-Fusion"))
        hbox = QHBoxLayout(gb)
        self.chk_autofuse_bch = QCheckBox(_("Fuse BCH"))
        self.chk_autofuse_bch.setToolTip(_("Automatically fuse plain BCH coins in the background."))
        self.chk_autofuse_bch.clicked.connect(self.clicked_autofuse_bch)
        hbox.addWidget(self.chk_autofuse_bch)
        hbox.addSpacing(16)
        self.chk_autofuse_tokens = QCheckBox(_("Fuse CashTokens"))
        self.chk_autofuse_tokens.setToolTip(token_qt.token_autofuse_tooltip())
        self.chk_autofuse_tokens.clicked.connect(self.clicked_autofuse_tokens)
        hbox.addWidget(self.chk_autofuse_tokens)
        hbox.addStretch(1)
        main_layout.addWidget(gb)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs, 1)

        self.bch_tab = QWidget()
        bch_layout = QVBoxLayout(self.bch_tab)

        hbox = QHBoxLayout()
        hbox.addWidget(QLabel(_('Fusion mode:')))
        self.mode_cb = mode_cb = QComboBox()

        hbox.addWidget(mode_cb)

        bch_layout.addLayout(hbox)

        self.gb_fuse_depth = gb = QGroupBox(_("Fusion Rounds"))
        gb.setToolTip(_("If checked, CashFusion will fuse each coin this many times.\n"
                        "If unchecked, Cashfusion will fuse indefinitely until paused."))
        hbox = QHBoxLayout(gb)
        self.chk_fuse_depth = chk = QCheckBox(_("Fuse coins this many times"))
        hbox.addWidget(chk, 1)
        self.sb_fuse_depth = sb = QSpinBox()
        sb.setRange(1, MAX_LIMIT_FUSE_DEPTH)
        if self.conf.fuse_depth <= 0:
            # Default it to this if unchecked
            self.sb_fuse_depth.setValue(self.GUI_DEFAULT_FUSE_DEPTH)
        sb.setMinimumWidth(75)
        hbox.addWidget(sb)
        chk.toggled.connect(self.edited_fuse_depth)
        sb.valueChanged.connect(self.edited_fuse_depth)
        bch_layout.addWidget(gb)

        self.gb_coinbase = gb = QGroupBox(_("Coinbase Coins"))
        vbox = QVBoxLayout(gb)
        self.cb_coinbase = QCheckBox(_('Auto-fuse coinbase coins (if mature)'))
        self.cb_coinbase.clicked.connect(self._on_cb_coinbase)
        vbox.addWidget(self.cb_coinbase)
        # The coinbase-related group box is hidden by default. It becomes
        # visible permanently when the wallet settings dialog has seen at least
        # one coinbase coin, indicating a miner's wallet. For most users the
        # coinbase checkbox is confusing, which is why we prefer to hide it.
        gb.setHidden(True)
        bch_layout.addWidget(gb)


        box = QGroupBox(_("Self-Fusing"))
        bch_layout.addWidget(box)
        slayout = QVBoxLayout(box)

        lbl = QLabel(_("Allow this wallet to participate multiply in the same fusion round?"))
        lbl.setWordWrap(True)
        slayout.addWidget(lbl)
        box = QHBoxLayout(); box.setContentsMargins(0,0,0,0)
        self.combo_self_fuse = QComboBox()
        self.combo_self_fuse.addItem(_('No'), 1)
        self.combo_self_fuse.addItem(_('Yes - as up to two players'), 2)
        box.addStretch(1)
        box.addWidget(self.combo_self_fuse)
        slayout.addLayout(box) ; del box

        self.combo_self_fuse.activated.connect(self.chose_self_fuse)


        self.stacked_layout = stacked_layout = QStackedLayout()
        bch_layout.addLayout(stacked_layout)

        # Stacked Layout pages ...

        # Normal
        normal_page_w = QWidget()
        normal_page_layout = QVBoxLayout(normal_page_w)
        self.confkey2idx['normal'] = stacked_layout.addWidget(normal_page_w)
        mode_cb.addItem(_('Normal'))
        lbl = QLabel("- " + _("Normal mode") + " -")
        lbl.setAlignment(Qt.AlignCenter)
        normal_page_layout.addWidget(lbl)

        # Consolidate
        consolidate_page_w = QWidget()
        consolidate_page_layout = QVBoxLayout(consolidate_page_w)
        self.confkey2idx['consolidate'] = stacked_layout.addWidget(consolidate_page_w)
        mode_cb.addItem(_('Consolidate'))
        lbl = QLabel("- " + _("Consolidation mode") + " -")
        lbl.setAlignment(Qt.AlignCenter)
        consolidate_page_layout.addWidget(lbl)

        # Fan-out
        fanout_page_w = QWidget()
        fanout_page_layout = QVBoxLayout(fanout_page_w)
        self.confkey2idx['fan-out'] = stacked_layout.addWidget(fanout_page_w)
        mode_cb.addItem(_('Fan-out'))
        lbl = QLabel("- " + _("Fan-out mode") + " -")
        lbl.setAlignment(Qt.AlignCenter)
        fanout_page_layout.addWidget(lbl)

        # Custom
        self.custom_page_w = custom_page_w = QWidget()
        custom_page_layout = QVBoxLayout(custom_page_w)
        custom_page_layout.setContentsMargins(0,0,0,0)
        self.confkey2idx['custom'] = stacked_layout.addWidget(custom_page_w)
        mode_cb.addItem(_('Custom'))

        mode_cb.currentIndexChanged.connect(self._on_mode_changed)  # intentionally connected after all items already added

        box = QGroupBox(_("Auto-Fusion Coin Selection")) ; custom_page_layout.addWidget(box)
        slayout = QVBoxLayout(box)

        grid = QGridLayout() ; slayout.addLayout(grid)

        self.radio_select_size = QRadioButton(_("Target typical output amount"))
        grid.addWidget(self.radio_select_size, 0, 0)
        self.radio_select_fraction = QRadioButton(_("Per-coin random chance"))
        grid.addWidget(self.radio_select_fraction, 1, 0)
        self.radio_select_count = QRadioButton(_("Target number of coins in wallet"))
        grid.addWidget(self.radio_select_count, 2, 0)

        self.radio_select_size.clicked.connect(self.edited_size)
        self.radio_select_fraction.clicked.connect(self.edited_fraction)
        self.radio_select_count.clicked.connect(self.edited_count)

        self.amt_selector_size = BTCAmountEdit(main_window.get_decimal_point)
        grid.addWidget(self.amt_selector_size, 0, 1)
        self.sb_selector_fraction = QDoubleSpinBox()
        self.sb_selector_fraction.setRange(0.1, 100.)
        self.sb_selector_fraction.setSuffix("%")
        self.sb_selector_fraction.setDecimals(1)
        grid.addWidget(self.sb_selector_fraction, 1, 1)
        self.sb_selector_count = QSpinBox()
        self.sb_selector_count.setRange(COIN_FRACTION_FUDGE_FACTOR, 9999)  # Somewhat hardcoded limit of 9999 is arbitrary, have this come from constants?
        grid.addWidget(self.sb_selector_count, 2, 1)

        self.amt_selector_size.editingFinished.connect(self.edited_size)
        self.sb_selector_fraction.valueChanged.connect(self.edited_fraction)
        self.sb_selector_count.valueChanged.connect(self.edited_count)

        # Clicking the radio button should bring its corresponding widget buddy into focus
        self.radio_select_size.clicked.connect(self.amt_selector_size.setFocus)
        self.radio_select_fraction.clicked.connect(self.sb_selector_fraction.setFocus)
        self.radio_select_count.clicked.connect(self.sb_selector_count.setFocus)

        low_warn_blurb = _("Are you trying to consolidate?")
        low_warn_tooltip = _("Click for consolidation tips")
        low_warn_blurb_link = '<a href="unused">' + low_warn_blurb + '</a>'
        self.l_warn_selection = QLabel("<center>" + low_warn_blurb_link + "</center>")
        self.l_warn_selection.setToolTip(low_warn_tooltip)
        self.l_warn_selection.linkActivated.connect(self._show_low_warn_help)
        self.l_warn_selection.setAlignment(Qt.AlignJustify|Qt.AlignVCenter)
        qs = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        qs.setRetainSizeWhenHidden(True)
        self.l_warn_selection.setSizePolicy(qs)
        slayout.addWidget(self.l_warn_selection)
        slayout.setAlignment(self.l_warn_selection, Qt.AlignCenter)

        box = QGroupBox(_("Auto-Fusion Limits")) ; custom_page_layout.addWidget(box)
        slayout = QVBoxLayout(box)
        grid = QGridLayout() ; slayout.addLayout(grid)
        grid.addWidget(QLabel(_("Number of queued fusions")), 0, 0)
        self.sb_queued_autofuse = QSpinBox()
        self.sb_queued_autofuse.setRange(1, 10)  # hard-coded rande 1-10, maybe have this come from some constants?
        self.sb_queued_autofuse.setMinimumWidth(50)  # just so it doesn't end up too tiny
        grid.addWidget(self.sb_queued_autofuse, 0, 1)
        self.cb_autofuse_only_all_confirmed = QCheckBox(_("Only auto-fuse when all coins are confirmed"))
        slayout.addWidget(self.cb_autofuse_only_all_confirmed)
        grid.addWidget(QWidget(), 0, 2); grid.setColumnStretch(2, 1) # spacer

        self.sb_queued_autofuse.valueChanged.connect(self.edited_queued_autofuse)
        self.cb_autofuse_only_all_confirmed.clicked.connect(self.clicked_confirmed_only)

        # / end pages
        self.tabs.addTab(self.bch_tab, _("BCH"))

        # the wallet's tokens (token_qt.py)
        self.tokens_tab = QWidget()
        tokens_layout = QVBoxLayout(self.tokens_tab)
        self.token_wallet_box = token_qt.TokenWalletBox(
            self.plugin, self.wallet, token_meta=getattr(main_window, 'token_meta', None),
            on_state_changed=self._sync_autofuse_controls, window=main_window)
        tokens_layout.addWidget(self.token_wallet_box)
        self.tabs.addTab(self.tokens_tab, _("CashTokens"))
        if self.plugin.token_fusing.is_autofusing(self.wallet) and not self.plugin.is_autofusing(self.wallet):
            self.tabs.setCurrentWidget(self.tokens_tab)

        cbut = CloseButton(self)
        main_layout.addLayout(Buttons(cbut))
        cbut.setDefault(False)
        cbut.setAutoDefault(False)

        self.idx2confkey = inv_dict(self.confkey2idx)  # This must be set-up before this function returns

        # We do this here in addition to in showEvent because on some platforms
        # (such as macOS), the window animates-in before refreshing properly and
        # then it refreshes, leading to a jumpy glitch. If we do this, it
        # slides-in already looking as it should.
        self.refresh()

    def _show_low_warn_help(self):
        low_warn_message = (
            _("If you wish to consolidate coins:")
            + "<ul>"
            + "<li>" + _("Specify a maximum of 1 queued fusion")
            + "<li>" + _("Set 'self-fusing' to 'No'")
            + "<li>" + _("Check the 'only when all coins are confirmed' checkbox")
            + "</ul>"
            + _("If you do not wish to necessarily consolidate coins, then it's"
                " perfectly acceptable to ignore this tip.")
        )
        self.show_message(low_warn_message, title=_('Help'), rich_text=True)

    def _sync_autofuse_controls(self):
        for chk, val in ((self.chk_autofuse_bch, self.plugin.is_autofusing(self.wallet)),
                         (self.chk_autofuse_tokens, self.plugin.token_fusing.is_autofusing(self.wallet))):
            chk.blockSignals(True)
            chk.setChecked(val)
            chk.blockSignals(False)

    def clicked_autofuse_bch(self, checked):
        self.plugin.set_bch_autofuse(self.wallet, checked, parent=self)

    def clicked_autofuse_tokens(self, checked):
        enabled = self.plugin.set_token_autofuse(self.wallet, checked, parent=self)
        if enabled and not self.token_wallet_box.chosen:
            self.tabs.setCurrentWidget(self.tokens_tab)

    def _on_mode_changed(self, idx : int):
        self.conf.fusion_mode = self.idx2confkey[idx]  # will raise on bad idx, which indicates programming error.
        self.refresh()

    def _on_cb_coinbase(self, checked : bool):
        self.conf.autofuse_coinbase = checked
        self.refresh()

    def _maybe_switch_page(self):
        mode = self.conf.fusion_mode
        oldidx = self.stacked_layout.currentIndex()
        try:
            idx = self.confkey2idx[mode]
            idx_custom = self.confkey2idx['custom']
            # The below conditional ensures that the custom page always
            # disappears from the layout if not selected. We do this because it
            # is rather large and makes this window unnecessarily big. Note this
            # only works if the 'custom' page is last.. otherwise bad things
            # happen!
            assert idx_custom == max(self.confkey2idx.values())  # ensures custom is last page otherwise this code breaks
            if idx == idx_custom:
                if not self.stacked_layout.itemAt(idx_custom):
                    self.stacked_layout.insertWidget(idx_custom, self.custom_page_w)
                self.custom_page_w.show()
            elif self.stacked_layout.count()-1 == idx_custom:
                self.stacked_layout.takeAt(idx_custom)
                self.custom_page_w.hide()
            self.stacked_layout.setCurrentIndex(idx)
            self.mode_cb.setCurrentIndex(idx)
        except KeyError as e:
            # should never happen because settings object filters out unknown modes
            raise RuntimeError(f"INTERNAL ERROR: Unknown fusion mode: '{mode}'") from e

        self.bch_tab.layout().invalidate()
        self.bch_tab.layout().activate()
        self.bch_tab.updateGeometry()
        self.tabs.updateGeometry()
        self.layout().invalidate()
        self.layout().activate()
        self.updateGeometry()
        self.resize(self.sizeHint())

        return idx == idx_custom

    def refresh(self):
        self.token_wallet_box.refresh()
        eligible, ineligible, sum_value, has_unconfirmed, has_coinbase = select_coins(self.wallet)

        select_type, select_amount = self.conf.selector

        edit_widgets = [self.amt_selector_size, self.sb_selector_fraction, self.sb_selector_count, self.sb_queued_autofuse,
                        self.cb_autofuse_only_all_confirmed, self.combo_self_fuse, self.stacked_layout, self.mode_cb,
                        self.cb_coinbase, self.sb_fuse_depth, self.chk_fuse_depth]
        try:
            for w in edit_widgets:
                # Block spurious editingFinished signals and valueChanged signals as
                # we modify the state and focus of widgets programatically below.
                # On macOS not doing this led to a very strange/spazzy UI.
                w.blockSignals(True)

            self.cb_coinbase.setChecked(self.conf.autofuse_coinbase)
            if not self.gb_coinbase.isVisible():
                cb_latch = self.conf.coinbase_seen_latch
                if cb_latch or self.cb_coinbase.isChecked() or has_coinbase:
                    if not cb_latch:
                        # Once latched to true, this UI element will forever be
                        # visible for this wallet.  It means the wallet is a miner's
                        # wallet and they care about coinbase coins.
                        self.conf.coinbase_seen_latch = True
                    self.gb_coinbase.setHidden(False)
                del cb_latch

            is_custom_page = self._maybe_switch_page()

            idx = 0
            if self.conf.self_fuse_players > 1:
                idx = 1
            self.combo_self_fuse.setCurrentIndex(idx)
            del idx

            if self.conf.fuse_depth > 0:
                self.sb_fuse_depth.setValue(self.conf.fuse_depth)
            self.chk_fuse_depth.setChecked(self.conf.fuse_depth > 0)
            self.sb_fuse_depth.setEnabled(self.conf.fuse_depth > 0)

            if is_custom_page:
                self.amt_selector_size.setEnabled(select_type == 'size')
                self.sb_selector_count.setEnabled(select_type == 'count')
                self.sb_selector_fraction.setEnabled(select_type == 'fraction')
                if select_type == 'size':
                    self.radio_select_size.setChecked(True)
                    sel_size = select_amount
                    if sum_value > 0:
                        sel_fraction = min(COIN_FRACTION_FUDGE_FACTOR * select_amount / sum_value, 1.)
                    else:
                        sel_fraction = 1.
                elif select_type == 'count':
                    self.radio_select_count.setChecked(True)
                    sel_size = max(sum_value / max(select_amount, 1), 10000)
                    sel_fraction = COIN_FRACTION_FUDGE_FACTOR / max(select_amount, 1)
                elif select_type == 'fraction':
                    self.radio_select_fraction.setChecked(True)
                    sel_size = max(sum_value * select_amount / COIN_FRACTION_FUDGE_FACTOR, 10000)
                    sel_fraction = select_amount
                else:
                    self.conf.selector = None
                    return self.refresh()
                sel_count = round(COIN_FRACTION_FUDGE_FACTOR / max(sel_fraction, 0.001))
                self.amt_selector_size.setAmount(round(sel_size))
                self.sb_selector_fraction.setValue(max(min(sel_fraction, 1.0), 0.001) * 100.0)
                self.sb_selector_count.setValue(sel_count)
                try: self.sb_queued_autofuse.setValue(self.conf.queued_autofuse)
                except (TypeError, ValueError): pass  # should never happen but paranoia pays off in the long-term
                conf_only = self.conf.autofuse_confirmed_only
                self.cb_autofuse_only_all_confirmed.setChecked(conf_only)
                self.l_warn_selection.setVisible(sel_fraction > 0.2 and (not conf_only or self.sb_queued_autofuse.value() > 1))
        finally:
            # re-enable signals
            for w in edit_widgets: w.blockSignals(False)


    def edited_size(self,):
        size = self.amt_selector_size.get_amount()
        if size is None or size < 10000:
            size = 10000
        self.conf.selector =  ('size', size)
        self.refresh()

    def edited_fraction(self,):
        fraction = max(self.sb_selector_fraction.value() / 100., 0.0)
        self.conf.selector = ('fraction', round(fraction, 3))
        self.refresh()

    def edited_count(self,):
        count = self.sb_selector_count.value()
        self.conf.selector =  ('count', count)
        self.refresh()

    def edited_queued_autofuse(self,):
        prevval = self.conf.queued_autofuse
        numfuse = self.sb_queued_autofuse.value()
        self.conf.queued_autofuse = numfuse
        if prevval > numfuse:
            for f in list(self.wallet._fusions_auto):
                f.stop('User decreased queued-fuse limit', not_if_running = True)
        self.refresh()

    def edited_fuse_depth(self,):
        prevval = self.conf.fuse_depth
        newval = self.sb_fuse_depth.value() if self.chk_fuse_depth.isChecked() else 0
        self.conf.fuse_depth = newval
        if prevval == 0 or (prevval > newval and newval != 0):
            for f in list(self.wallet._fusions_auto):
                f.stop('User decreased fuse depth limit', not_if_running = False)
        # update the send tab label for the "spend only confirmed coins" checkbox
        main_window = self.wallet.weak_window and self.wallet.weak_window()
        if main_window:
            chk = main_window.findChild(QCheckBox, 'spend_only_fused_chk', Qt.FindChildrenRecursively)
            if chk:
                label, tooltip = self.plugin.get_spend_only_fused_coins_checkbox_attributes(self.wallet)
                chk.setText(label)
                chk.setToolTip(tooltip)
            # Coins tab may need redisplay if we changed these settings
            if prevval != newval:
                main_window.utxo_list.update()
        self.refresh()

    def clicked_confirmed_only(self, checked):
        self.conf.autofuse_confirmed_only = checked
        self.refresh()

    def chose_self_fuse(self,):
        sel = self.combo_self_fuse.currentData()
        oldsel = self.conf.self_fuse_players
        if oldsel != sel:
            self.conf.self_fuse_players = sel
            # Refresh BCH pool tags. Token rounds always have a one-player limit.
            with self.wallet.lock:
                for f in self.wallet._fusions:
                    if not isinstance(f, token_wallet.TokenFusion):
                        f.stop('User changed self-fuse limit', not_if_running=True)
        self.refresh()

    def closeEvent(self, event):
        super().closeEvent(event)
        if event.isAccepted():
            self.setParent(None)
            del self.wallet._cashfusion_settings_window

    def showEvent(self, event):
        super().showEvent(event)
        if event.isAccepted():
            self.refresh()


class ServerFusionsBaseMixin:
    def __init__(self, plugin, refresh_interval=2000):
        assert isinstance(self, QWidget)
        self.plugin = plugin
        self.refresh_interval = refresh_interval

        self.timer_refresh = QTimer(self)
        self.timer_refresh.setSingleShot(False)
        self.timer_refresh.timeout.connect(self.refresh)

    def _on_show(self):
        self.timer_refresh.start(self.refresh_interval)
        self.refresh()

    def _on_hide(self):
        self.timer_refresh.stop()

    def showEvent(self, event):
        super().showEvent(event)
        if event.isAccepted():
            self._on_show()

    def hideEvent(self, event):
        super().hideEvent(event)
        if event.isAccepted():
            self._on_hide()

    def closeEvent(self, event):
        super().closeEvent(event)
        if event.isAccepted():
            self._on_hide()

    def refresh(self):
        raise NotImplementedError('ServerFusionsBaseMixin refresh() needs an implementation')


class ServerWidget(ServerFusionsBaseMixin, QWidget):
    def __init__(self, plugin, parent=None):
        QWidget.__init__(self, parent)
        ServerFusionsBaseMixin.__init__(self, plugin)

        main_layout = QVBoxLayout(self)

        self.serverbox = QGroupBox(_("Server"))
        main_layout.addWidget(self.serverbox)
        #self.serverbox.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)

        slayout = QVBoxLayout(self.serverbox)

        self.l_server_status = QLabel()
        slayout.addWidget(self.l_server_status)

        self.t_server_waiting = QTableWidget()
        self.t_server_waiting.setColumnCount(3)
        self.t_server_waiting.setRowCount(len(Params.tiers))
        self.t_server_waiting.setHorizontalHeaderLabels([_('Tier (sats)'), _('Num players'), ''])
        for i, t in enumerate(Params.tiers):
            button = QPushButton(_("Start"))
            button.setDefault(False); button.setAutoDefault(False)  # on some platforms if we don't do this, one of the buttons traps "Enter" key
            button.clicked.connect(partial(self.clicked_start_fuse, t))
            self.t_server_waiting.setCellWidget(i, 2, button)
        slayout.addWidget(self.t_server_waiting)

    def sizeHint(self):
        return QSize(300, 150)

    def refresh(self):
        if self.is_server_running():
            self.t_server_waiting.setEnabled(True)
            self.l_server_status.setText(_('Server status: ACTIVE') + f' {self.plugin.fusion_server.host}:{self.plugin.fusion_server.port}')
            table = self.t_server_waiting
            table.setRowCount(len(self.plugin.fusion_server.waiting_pools))
            for i,(t,pool) in enumerate(self.plugin.fusion_server.waiting_pools.items()):
                table.setItem(i,0,QTableWidgetItem(str(t)))
                table.setItem(i,1,QTableWidgetItem(str(len(pool.pool))))
        else:
            self.t_server_waiting.setEnabled(False)
            self.l_server_status.setText(_('Server status: NOT RUNNING'))

    def is_server_running(self):
        return bool(self.plugin.fusion_server)

    def clicked_start_fuse(self, tier, event):
        if self.plugin.fusion_server is None:
            return
        self.plugin.fusion_server.start_fuse(tier)


class FusionsWindow(ServerFusionsBaseMixin, QDialog):
    def __init__(self, plugin):
        QDialog.__init__(self, parent=None)
        ServerFusionsBaseMixin.__init__(self, plugin, refresh_interval=1000)

        self.setWindowTitle(_("CashFusion - Fusions"))
        self.setWindowIcon(icon_fusion_logo)

        main_layout = QVBoxLayout(self)

        clientbox = QGroupBox(_("Fusions"))
        main_layout.addWidget(clientbox)

        clayout = QVBoxLayout(clientbox)

        self.t_active_fusions = QTreeWidget()
        self.t_active_fusions.setRootIsDecorated(False)
        self.t_active_fusions.setHeaderLabels([_('Wallet'), _('Asset'), _('Status'), _('Status Extra')])
        self.t_active_fusions.setColumnWidth(0, 135)
        self.t_active_fusions.setColumnWidth(1, 175)
        self.t_active_fusions.setColumnWidth(2, 80)
        self.t_active_fusions.setContextMenuPolicy(Qt.CustomContextMenu)
        self.t_active_fusions.customContextMenuRequested.connect(self.create_menu_active_fusions)
        self.t_active_fusions.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.t_active_fusions.itemDoubleClicked.connect(self.on_double_clicked)
        clayout.addWidget(self.t_active_fusions)

        self.resize(700, 240)  # TODO: Have this somehow not be hard-coded

    def refresh(self):
        tree = self.t_active_fusions
        reselect_fusions = set(i.data(0, Qt.UserRole)() for i in tree.selectedItems())
        reselect_fusions.discard(None)
        reselect_items = []
        tree.clear()
        for fusion in reversed(self.plugin.get_all_fusions()):
            wname = fusion.target_wallet.diagnostic_name()
            asset, asset_tip = token_qt.fusion_asset(self.plugin, fusion)
            status, status_ext = fusion.status
            item = QTreeWidgetItem([wname, asset, status, status_ext])
            item.setToolTip(0, wname)  # this doesn't always fit in the column
            item.setToolTip(1, asset_tip)
            item.setToolTip(3, status_ext or '')  # neither does this
            item.setData(0, Qt.UserRole, weakref.ref(fusion))
            if fusion in reselect_fusions:
                reselect_items.append(item)
            tree.addTopLevelItem(item)
        for item in reselect_items:
            item.setSelected(True)

    def create_menu_active_fusions(self, position):
        selected = self.t_active_fusions.selectedItems()
        if not selected:
            return

        fusions = set(i.data(0, Qt.UserRole)() for i in selected)
        fusions.discard(None)
        statuses = set(f.status[0] for f in fusions)
        selection_of_1_fusion = list(fusions)[0] if len(fusions) == 1 else None
        has_live = 'running' in statuses or 'waiting' in statuses

        menu = QMenu()
        def cancel():
            for fusion in fusions:
                fusion.stop(_('Stop requested by user'))
        if has_live:
            if 'running' in statuses:
                msg = _('Cancel (at end of round)')
            else:
                msg = _('Cancel')
            menu.addAction(msg, cancel)
        if selection_of_1_fusion and selection_of_1_fusion.txid:
            menu.addAction(_("View Tx..."), lambda: self._open_tx_for_fusion(selection_of_1_fusion))
        if not menu.isEmpty():
            menu.exec_(self.t_active_fusions.viewport().mapToGlobal(position))

    def on_double_clicked(self, item, column):
        self._open_tx_for_fusion( item.data(0, Qt.UserRole)() )

    def _open_tx_for_fusion(self, fusion):
        if not fusion or not fusion.txid or not fusion.target_wallet:
            return
        wallet = fusion.target_wallet
        window = wallet.weak_window and wallet.weak_window()
        txid = fusion.txid
        if window:
            tx = window.wallet.transactions.get(txid)
            if tx:
                window.show_transaction(tx, wallet.get_label(txid))
            else:
                window.show_error(_("Transaction not yet in wallet"))
