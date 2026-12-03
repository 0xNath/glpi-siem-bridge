# glpi-siem-bridge: notes for coding agents

Unified security audit log aggregator and SIEM exporter for GLPI 11 & 12 (`plugin/`, PHP >= 8.2, plugin key `siembridge`, namespace `GlpiPlugin\SiemBridge`).

See `CLAUDE.md` for full engineering and security invariants.

## Essentials

- Answer the maintainer in French; keep code, comments, docs, and commit messages in English.
- License: `GPL-3.0-or-later`.
- Never push secrets, API tokens, or real tenant URLs into code, tests, or docs.
- All SIEM sinks and `setup.php` MUST remain strictly fail-open: a SIEM outage or misconfiguration must never break GLPI boot or user requests.
- Every `AuditEvent` MUST pass through `SecretScrubber` before serialization or export.
- Verify changes by running `find plugin -name '*.php' -print0 | xargs -0 -n1 php -l` and every `plugin/tests/*_test.php`.
- Pin all GitHub Actions in `.github/workflows/` to full commit SHAs.
