"""Exercise the batch driver's setup and exit-code handling without building."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


DRIVER = Path(__file__).with_name("run_all.cmd").read_text(encoding="utf-8")


@unittest.skipUnless(os.name == "nt", "Windows batch driver")
class RunnerTests(unittest.TestCase):
    def run_fragment(self, folder, source):
        script = Path(folder) / "check.cmd"
        script.write_text("@echo off\nsetlocal enabledelayedexpansion\n" + source,
                          encoding="ascii")
        return subprocess.run(
            ["cmd.exe", "/d", "/c", script.name], cwd=folder,
            env=dict(os.environ, TEMP=folder, TMP=folder), timeout=15,
            capture_output=True, text=True, check=True).stdout.splitlines()

    def test_workspaces_are_independent(self):
        self.assertNotIn("taskkill", DRIVER.lower())
        start = DRIVER.index('set "VORDR_TEST_HKCU="')
        setup = DRIVER[start:DRIVER.index("echo Test files", start)]
        with tempfile.TemporaryDirectory(prefix="runner test ") as folder:
            first, second = [
                Path(self.run_fragment(folder, setup + "echo %WORK%\n")[0])
                for _ in range(2)
            ]
            self.assertNotEqual(first, second)
            self.assertTrue(first.is_dir() and second.is_dir())

    def test_zip_import_requires_a_positive_count_below_error_range(self):
        start = DRIVER.index('    set "ZN=!errorlevel!"')
        check = DRIVER[start:DRIVER.index("\n)\n", start)]
        with tempfile.TemporaryDirectory() as folder:
            for code, expected in [(-1, "FAIL"), (0, "FAIL"), (1, "PASS"),
                                   (57343, "PASS"), (57344, "FAIL")]:
                with self.subTest(code=code):
                    lines = self.run_fragment(folder, f"""set RT=PASS
(
    cmd /d /c exit /b {code}
{check}
)
echo %RT%
""")
                    self.assertEqual(lines[-1], expected)


if __name__ == "__main__":
    unittest.main()
