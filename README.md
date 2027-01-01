# asar-boundary-audit

[![CI](https://github.com/PolishLithuanianCommonwealth/asar-boundary-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/PolishLithuanianCommonwealth/asar-boundary-audit/actions/workflows/ci.yml)

Dependency-free static analyzer for packaged Electron `.asar` bundles and unpacked application trees. It parses Chromium-pickle `.asar` headers directly in memory without extracting untrusted paths to disk and audits renderer-to-main privilege boundaries.

## What It Checks

| Rule ID | CWE | Severity | Check |
| :--- | :--- | :--- | :--- |
| `ASAR001` | CWE-250 | Critical | `nodeIntegration: true` enabled in `BrowserWindow` options |
| `ASAR002` | CWE-693 | High | `contextIsolation: false` allowing renderer prototype pollution of preload context |
| `ASAR003` | CWE-269 | Medium | `sandbox: false` disabling the Chromium renderer sandbox |
| `ASAR004` | CWE-346 | High | `webSecurity: false` disabling same-origin protections |
| `ASAR005` | CWE-94 | High | Raw `ipcRenderer` channel passthrough exposed via `contextBridge.exposeInMainWorld` |
| `ASAR006` | CWE-346 | Medium | `ipcMain.handle` / `ipcMain.on` handlers lacking `event.senderFrame` origin checks |
| `ASAR007` | CWE-78 | High | `shell.openExternal` called on dynamic input without an `https:` scheme allowlist |
| `ASAR008` | CWE-22 | Medium | Custom `protocol.registerFileProtocol` / `protocol.handle` handlers lacking root path confinement |
| `ASAR009` | CWE-601 | Low | `BrowserWindow` created without visible `will-navigate` or `setWindowOpenHandler` navigation guard |

## Usage

```bash
pip install -e .

# Audit a packaged Electron app.asar directly in memory
asar-audit /path/to/resources/app.asar

# Emit SARIF 2.1.0 for CI / code-scanning pipelines and fail on High+ findings
asar-audit /path/to/resources/app.asar --format sarif --fail-on high > results.sarif
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
