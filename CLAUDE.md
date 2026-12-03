# CLAUDE.md — glpi-siem-bridge

## Project Overview

`glpi-siem-bridge` is a GLPI 11 & 12 plugin (`siembridge`, namespace `GlpiPlugin\SiemBridge`, PHP >= 8.2, `GPL-3.0-or-later`) that aggregates security audit events across GLPI core and the 0xNath plugin suite (`glpi-documentaliste`, `glpi-vault`, `glpi-hive`, `glpi-realtime`, `glpi-chatbridge`, `glpi-runbooks`) and exports them to SIEM platforms (Dynatrace Grail, Wazuh, Splunk HEC, Microsoft Sentinel, RFC 5424 Syslog, ArcSight CEF, JSONL).

## Security & Reliability Invariants

1. **Zero-secret export**: `SecretScrubber` runs unconditionally inside `AuditEvent::__construct()`. Never bypass it. Sensitive keys (`password`, `token`, `secret`, `api_key`, `authorization`, `session_id`, `plaintext`, etc.) and embedded secret value patterns (`dt0c01.*`, `Bearer ...`, `ghp_*`, `sk-*`, `AKIA*`, JWTs, PEM keys, URL credentials) MUST be redacted before export.
2. **Fail-open everywhere**: `setup.php`, `Collector`, `BatchQueue`, `CronFlush`, and all `SinkInterface` implementations must never throw uncaught exceptions into GLPI request lifecycles.
3. **Encrypted sink credentials**: All sink tokens/secrets must be listed in `Config::SECURED_KEYS` and registered via `Hooks::SECURED_CONFIGS`.
4. **TLS by default**: `HttpWebhookSink` and `DynatraceGrailSink` enforce HTTPS and TLS certificate verification (`verifyTls = true`) by default.
5. **Bounded failure state**: `BatchQueue` enforces exponential backoff (`base * 2^(attempt-1)` capped at `backoffMaxSeconds`), `maxRetries`, and a bounded dead-letter cap (`maxDeadLetter`).

## Verification Commands

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for f in plugin/tests/*_test.php; do php "$f" || exit 1; done
```

## CI & Dependencies

- Pin every GitHub Action in `.github/workflows/` to a full 40-character commit SHA.
- Keep unit tests self-contained with zero external runtime dependencies so they run cleanly on PHP 8.2, 8.3, and 8.4.
