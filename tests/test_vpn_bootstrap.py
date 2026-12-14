"""Bootstrap CLI smoke tests. Never execute host modification paths."""
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools/vpn-bootstrap"

class BootstrapCLI(unittest.TestCase):
    def test_syntax(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)

    def test_cli(self):
        checks = [
            (["--help"], 0, "Usage:"),
            ([], 1, "specify --role"),
            (["--role", "standalone"], 1, "specify --bind-address"),
            (["--role", "gateway", "--bind-address", "192.0.2.1", "--port", "65536"], 1, "invalid TCP port"),
            (["--role", "gateway", "--bind-address", "192.0.2.1", "--port", "0"], 1, "invalid TCP port"),
            (["--role"], 1, "missing value"),
            (["--bad"], 1, "unknown option"),
        ]
        for args, code, message in checks:
            with self.subTest(args=args):
                p = subprocess.run(["bash", str(SCRIPT), *args],
                    capture_output=True, text=True, timeout=5)
                self.assertEqual(p.returncode, code)
                self.assertIn(message, p.stdout + p.stderr)

if __name__ == "__main__":
    unittest.main()
