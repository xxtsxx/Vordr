"""Check the visibility lists that make overlapping Settings pages safe."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SettingsPages(unittest.TestCase):
    def test_page_membership(self):
        rc = (ROOT / "vordr.rc").read_text(encoding="utf-8")
        dialog = rc.split("DLG_SETTINGS DIALOGEX", 1)[1].split("}", 1)[0]
        asm = (ROOT / "src/gui.asm").read_text(encoding="utf-8")
        table = asm.split("settings_pages label word", 1)[1].split("g_setrows label byte", 1)[0]

        # Shared controls precede the first page heading. Each button has a
        # matching heading and one zero-terminated list, in sidebar order.
        names = re.findall(r"IDC_V_NAV_(\w+)", dialog)
        pages = re.split(r"(?=IDC_V_PAGE_\w+)", dialog)[1:]
        lists = re.split(r"(?m)^\s*dw\s+0\b", table)[:-1]
        self.assertEqual(len(names), 5)
        self.assertEqual(len(names), len(pages))
        self.assertEqual(len(names), len(lists))
        for name, page, group in zip(names, pages, lists):
            with self.subTest(name=name):
                self.assertTrue(page.startswith("IDC_V_PAGE_" + name + ","))
                self.assertCountEqual(re.findall(r"IDC_V_\w+", page),
                                      re.findall(r"IDC_V_\w+", group))
