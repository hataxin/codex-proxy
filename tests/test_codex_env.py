"""Windows integration test. Use a disposable CODEX_HOME and a local HTTP stub."""
import json
import os
import shutil
import socketserver
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
HEADER = b"# Managed by Codex-Proxy (local HTTP proxy)\n"


class Tunnel(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        if self.rfile.readline(256).startswith(b"CONNECT api.openai.com:443 "):
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")


@unittest.skipUnless(os.name == "nt", "Windows PowerShell required")
class CodexEnvTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        for sub in ("scripts", "desktop", "cli", "home"):
            (self.work / sub).mkdir()
        self.file = self.work / "home" / ".env"
        self.config = self.work / "desktop" / "config.json"
        shutil.copyfile(SCRIPTS / "setup.bat", self.work / "setup.bat")
        # Isolate discovery so [P] cannot write to the machine's installed CLI.
        src = (SCRIPTS / "setup.ps1").read_text(encoding="utf-8-sig")
        marker = "# ---- 主流程 ----"
        self.assertEqual(src.count(marker), 1)
        stubs = """
function Get-DesktopState { [pscustomobject]@{HasTarget=$true;Display='Test';HookState='Off'} }
function Find-CliDirectory { return '' }
"""
        (self.work / "scripts/setup.ps1").write_text(src.replace(marker, stubs), encoding="utf-8-sig")
        srv = socketserver.TCPServer(("127.0.0.1", 0), Tunnel)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, args=(.03,), daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]
        self.configure("127.0.0.1", self.port)

    def configure(self, host, port):
        self.config.write_text(json.dumps({"proxy": {"host": host, "port": port, "type": "http"}}))

    def launch(self, mode, keys="", success=True):
        cmd = [str(self.work / "setup.bat"), "-Mode", mode, "-SkipProbe"]
        env = dict(os.environ, CODEX_HOME=str(self.file.parent))
        result = subprocess.run(cmd, env=env, cwd=self.work, input=keys.encode(), capture_output=True,
                                timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode("utf8", "replace"))

    def test_opt_in_restart_pause_resume_and_remove(self):
        self.launch("Interactive", f"P\n{self.port}\n\n0\n")
        self.assertFalse(self.file.exists())
        self.launch("EnableCodexEnv")
        expected = HEADER + "".join(f"{key}_PROXY=http://127.0.0.1:{self.port}\n"
                                    for key in ("HTTP", "HTTPS")).encode()
        self.assertEqual(self.file.read_bytes(), expected)
        stamp = self.file.stat().st_mtime_ns
        self.launch("EnableCodexEnv")
        self.assertEqual(self.file.stat().st_mtime_ns, stamp)
        self.launch("Interactive", "P\n0\n\n0\n")
        self.assertEqual(self.file.read_bytes(), HEADER)
        self.launch("Interactive", f"P\n{self.port}\n\n0\n")
        self.assertEqual(self.file.read_bytes(), expected)
        self.launch("DisableCodexEnv")
        self.launch("DisableCodexEnv")
        self.assertFalse(self.file.exists())

    def test_no_overwrite_of_existing_settings(self):
        self.launch("EnableCodexEnv")
        original = self.file.read_bytes()
        for data in (b"", b"OTHER=value\n", original + b"OTHER=x\n", original + b"\x00"):
            with self.subTest(length=len(data)):
                self.file.write_bytes(data)
                for action in ("EnableCodexEnv", "DisableCodexEnv"):
                    self.launch(action, success=False)
                    self.assertEqual(self.file.read_bytes(), data)

    def test_reject_remote_and_disabled_endpoints(self):
        for host, port in (("invalid.example", self.port), ("127.0.0.1", 0)):
            self.configure(host, port)
            self.launch("EnableCodexEnv", success=False)
            self.assertFalse(self.file.exists())


if __name__ == "__main__":
    unittest.main()
