import os
import unittest
from types import SimpleNamespace

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from PyQt5.QtWidgets import QApplication

from electroncash_plugins.wizardconnect.qt import Plugin


class TestQtIcon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def test_init_qt_loads_bundled_logo(self):
        plugin = Plugin.__new__(Plugin)
        plugin.initted = False
        plugin.windows = {}

        Plugin.init_qt(plugin, SimpleNamespace(windows=[]))

        self.assertFalse(plugin.wc_pixmap.isNull())
