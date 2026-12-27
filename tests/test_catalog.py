"""Verify the actual Volatility entry points used by memdfir."""
from importlib.util import find_spec
import shutil
import subprocess
import unittest

from analyzer.core.extraction import PLUGINS, plugin_plan
from analyzer.core.runs import collection_profile


class CatalogTests(unittest.TestCase):
    @unittest.skipUnless(find_spec("volatility3"), "Install the image extra to check Volatility")
    def test_installed_catalog(self):
        from volatility3 import framework, plugins
        from volatility3.framework.deprecation import PluginRenameClass

        vol = shutil.which("vol")
        self.assertIsNotNone(vol)
        help_text = subprocess.check_output([vol, "--help"], text=True, timeout=90)
        names = {line.split()[0] for line in help_text.splitlines()
                 if line.strip().startswith("windows.")}
        framework.import_files(plugins, True)
        catalog = framework.list_plugins()
        for name in PLUGINS.values():
            with self.subTest(plugin=name):
                self.assertIn(name, names)
                cls = catalog[name]
                self.assertFalse(issubclass(cls, PluginRenameClass))
                self.assertNotIn("deprecated", (cls.__doc__ or "").lower())
        self.assertEqual(len({catalog[name] for name in PLUGINS.values()}), 56)

    def test_legacy_amcache_names(self):
        aliases = ["amcache", "windows.amcache.Amcache", "registry.amcache",
                   "windows.registry.amcache.Amcache"]
        self.assertEqual(plugin_plan([], include=aliases), ["registry.amcache"])
        for name in aliases:
            self.assertNotIn("registry.amcache", plugin_plan([], exclude=[name]))
        self.assertIn("registry.getcellroutine", plugin_plan([]))
        legacy = (set(PLUGINS) - {"registry.getcellroutine"}) | {"amcache"}
        self.assertEqual(collection_profile(legacy), "full")
        self.assertEqual(collection_profile(PLUGINS), "full")


if __name__ == "__main__":
    unittest.main()
