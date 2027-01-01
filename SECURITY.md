# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |

## Threat Model & Parser Safety

`asar-boundary-audit` frequently inspects untrusted third-party `.asar` archives. Archive traversal is performed strictly in memory without writing archive entries to disk, and entry offsets, sizes, and path segments (`..`, separators) are validated against archive bounds prior to slicing.

## Reporting a Vulnerability

If you discover a parser memory-exhaustion bug, path-traversal bypass, or malformed-header crash in `asar-boundary-audit`, please report it privately via [GitHub Private Vulnerability Reporting](https://github.com/PolishLithuanianCommonwealth/asar-boundary-audit/security/advisories/new) rather than opening a public issue. Include a minimal synthetic `.asar` generator or header reproduction if possible.
