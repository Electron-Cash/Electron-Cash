import json
import os
import tempfile
import unittest
import zipfile
from unittest.mock import Mock, patch

from electroncash.plugins import ExternalPluginCodes, Plugins
from electroncash.simple_config import SimpleConfig


MANIFEST = {
    'display_name': 'WizardConnect',
    'description': 'Connect dapps to your wallet',
    'version': '0.2.0',
    'minimum_ec_version': '4.0.0',
    'package_name': 'wizardconnect',
}


class TestRejectedExternalPlugin(unittest.TestCase):
    """An external ZIP that is now bundled must not lose the user's setting."""

    def setUp(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.directory = tempdir.name
        self.config = SimpleConfig({'electron_cash_path': self.directory})
        external_dir = os.path.join(self.directory, 'external_plugins')
        os.makedirs(external_dir, exist_ok=True)
        self._write_zip(external_dir, MANIFEST)
        self.plugins = Plugins.__new__(Plugins)
        self.plugins.config = self.config
        self.plugins.internal_plugin_metadata = {'wizardconnect': {'available_for': ['qt']}}
        self.plugins.internal_plugins = {}
        self.plugins.external_plugins = {}
        self.plugins.external_plugin_metadata = {}
        self.plugins.load_internal_plugin = Mock()

    def _write_zip(self, directory, manifest):
        name = manifest['package_name'] + '-0.2.0.zip'
        with zipfile.ZipFile(os.path.join(directory, name), 'w') as archive:
            archive.writestr('manifest.json', json.dumps(manifest))

    def test_enabled_external_enables_and_loads_internal(self):
        self.config.set_key('use_external_wizardconnect', True)

        self.plugins.load_external_plugins()

        self.assertTrue(self.config.get('use_wizardconnect'))
        self.plugins.load_internal_plugin.assert_called_once_with('wizardconnect')
        self.assertEqual(self.plugins.external_plugin_metadata, {})

    def test_internal_setting_wins(self):
        self.config.set_key('use_external_wizardconnect', True)
        self.config.set_key('use_wizardconnect', False)

        self.plugins.load_external_plugins()

        self.assertFalse(self.config.get('use_wizardconnect'))
        self.plugins.load_internal_plugin.assert_not_called()

    def test_other_same_name_collisions_are_not_migrated(self):
        external_dir = os.path.join(self.directory, 'external_plugins')
        other = dict(MANIFEST, package_name='cosigner_pool')
        self._write_zip(external_dir, other)
        self.plugins.internal_plugin_metadata['cosigner_pool'] = {'available_for': ['qt']}
        self.config.set_key('use_external_cosigner_pool', True)

        self.plugins.load_external_plugins()

        self.assertIsNone(self.config.get('use_cosigner_pool'))
        self.plugins.load_internal_plugin.assert_not_called()

    def test_only_exact_true_migrates(self):
        self.config.set_key('use_external_wizardconnect', 1)

        self.plugins.load_external_plugins()

        self.assertIsNone(self.config.get('use_wizardconnect'))
        self.plugins.load_internal_plugin.assert_not_called()

    def test_save_failure_still_loads_internal(self):
        self.config.set_key('use_external_wizardconnect', True)

        with patch.object(self.config, 'save_user_config', side_effect=OSError('read-only')):
            self.plugins.load_external_plugins()

        self.assertIs(self.config.get('use_wizardconnect'), True)
        self.plugins.load_internal_plugin.assert_called_once_with('wizardconnect')

    def test_install_rejects_bundled_name(self):
        archive = os.path.join(self.directory, 'external_plugins', 'wizardconnect-0.2.0.zip')

        self.assertEqual(
            self.plugins.install_external_plugin(archive),
            ExternalPluginCodes.NAME_ALREADY_IN_USE,
        )

    def test_disabled_external_leaves_internal_unset(self):
        self.plugins.load_external_plugins()

        self.assertIsNone(self.config.get('use_wizardconnect'))
        self.plugins.load_internal_plugin.assert_not_called()


if __name__ == '__main__':
    unittest.main()
