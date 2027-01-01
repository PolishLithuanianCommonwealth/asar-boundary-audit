from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from asar_audit.cli import main
from asar_audit.parser import AsarFormatError, build_asar_bytes, iter_asar_text_files
from asar_audit.scanner import scan_sources


class TestAsarBoundaryAudit(unittest.TestCase):
    def test_binary_asar_parsing_and_boundary_rules(self) -> None:
        files = {
            "package.json": b'{"name":"sample-app","main":"dist/main.js"}',
            "dist/main.js": (
                b"const { BrowserWindow, ipcMain, shell, protocol } = require('electron');\n"
                b"function createWindow() {\n"
                b"  return new BrowserWindow({\n"
                b"    webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false }\n"
                b"  });\n"
                b"}\n"
                b"ipcMain.handle('open-link', async (_event, targetUrl) => {\n"
                b"  return shell.openExternal(targetUrl);\n"
                b"});\n"
                b"protocol.registerFileProtocol('app', (request, callback) => {\n"
                b"  callback({ path: '/opt/app/' + request.url.slice(6) });\n"
                b"});\n"
            ),
            "dist/preload.js": (
                b"const { contextBridge, ipcRenderer } = require('electron');\n"
                b"contextBridge.exposeInMainWorld('bridge', {\n"
                b"  callAny: (ch, data) => ipcRenderer.invoke(ch, data)\n"
                b"});\n"
            ),
            "node_modules/ignored/index.js": b"const x = { nodeIntegration: true };\n",
        }

        blob = build_asar_bytes(files)
        with tempfile.TemporaryDirectory() as tmp:
            asar_file = Path(tmp) / "app.asar"
            asar_file.write_bytes(blob)

            extracted = list(iter_asar_text_files(asar_file))
            paths = {f.logical_path for f in extracted}
            self.assertIn("dist/main.js", paths)
            self.assertIn("dist/preload.js", paths)
            self.assertNotIn("node_modules/ignored/index.js", paths)

            findings = scan_sources(extracted)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ASAR001", rule_ids)
            self.assertIn("ASAR002", rule_ids)
            self.assertIn("ASAR003", rule_ids)
            self.assertIn("ASAR005", rule_ids)
            self.assertIn("ASAR006", rule_ids)
            self.assertIn("ASAR007", rule_ids)
            self.assertIn("ASAR008", rule_ids)
            self.assertIn("ASAR009", rule_ids)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exit_code = main([str(asar_file), "--format", "sarif", "--fail-on", "high"])
            self.assertEqual(exit_code, 1)
            sarif_doc = json.loads(buf.getvalue())
            self.assertEqual(sarif_doc["version"], "2.1.0")

    def test_hardened_ipc_and_open_external_pass_cleanly(self) -> None:
        files = {
            "src/main.js": (
                b"const { ipcMain, shell } = require('electron');\n"
                b"ipcMain.handle('open-docs', (event, rawUrl) => {\n"
                b"  if (!event.senderFrame || !event.senderFrame.url.startsWith('app://local/')) return;\n"
                b"  const parsed = new URL(rawUrl);\n"
                b"  if (parsed.protocol === 'https:') shell.openExternal(parsed.toString());\n"
                b"});\n"
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            asar_file = Path(tmp) / "clean.asar"
            asar_file.write_bytes(build_asar_bytes(files))
            findings = scan_sources(list(iter_asar_text_files(asar_file)))
            self.assertEqual(findings, [])

    def test_rejects_truncated_asar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "broken.asar"
            bad.write_bytes(b"short")
            with self.assertRaises(AsarFormatError):
                list(iter_asar_text_files(bad))


if __name__ == "__main__":
    unittest.main()
