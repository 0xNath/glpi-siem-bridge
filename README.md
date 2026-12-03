# glpi-siem-bridge

[![CI](https://github.com/0xNath/glpi-siem-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-siem-bridge/actions/workflows/ci.yml)
![GLPI](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)
![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.2-777BB4)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-green)

Unified security audit log aggregator and SIEM exporter for **GLPI 11 & 12** and the entire 0xNath GLPI plugin suite (`glpi-documentaliste`, `glpi-vault`, `glpi-hive`, `glpi-realtime`, `glpi-chatbridge`, `glpi-runbooks`).

## Features

- **Unified NIS2 / ISO 27001 / GDPR Audit Schema (`AuditEvent`, `Collector`)**: Normalizes security events from GLPI core and ecosystem plugins into a strict, ECS 8.x-aligned schema with compliance framework tags (`NIS2-Art21`, `ISO27001-A.8.15`, `GDPR-Art32`, `EU-AI-Act-Art12`).
- **Unconditional Zero-Secret Scrubbing (`SecretScrubber`)**: Automatically strips/redacts sensitive field names (`password`, `token`, `secret`, `api_key`, `authorization`, `session_id`, `plaintext`, etc.) and embedded secret patterns (Dynatrace `dt0c01.*`, Bearer/Splunk headers, GitHub PATs, `sk-*`, AWS `AKIA*`, JWTs, PEM private keys, inline URL credentials) before export.
- **Multi-Format Export (`Formatter\*`)**:
  - **JSON / NDJSON** (`JsonFormatter`): Elastic Common Schema (ECS) & Dynatrace Grail compatible.
  - **ArcSight CEF:0** (`CefFormatter`): RFC-compliant header (`|`, `\`) and extension (`=`, `\`, `\r`, `\n`) escaping.
  - **RFC 5424 Syslog** (`SyslogRfc5424Formatter`): Standard `<PRI>1` framing with structured data (`[glpi@32473 ...]`) and SD-PARAM escaping.
- **Fail-Open Async Sinks (`Sink\*`, `BatchQueue`, `CronFlush`)**:
  - `DynatraceGrailSink`: Native `/api/v2/logs/ingest` with `Authorization: Api-Token` (`logs.ingest` scope only).
  - `HttpWebhookSink`: HTTPS-by-default webhook with TLS verification for Splunk HEC, Microsoft Sentinel DCR Logs Ingestion API, and Wazuh/Fluent Bit HTTP collectors.
  - `FileJsonlSink`: Append-only `LOCK_EX` JSONL with optional size rotation for local Wazuh agent / Filebeat / rsyslog tailing.
  - `BatchQueue` + `siemflush` CronTask: Exponential backoff, configurable retry limits, and a bounded dead-letter ring. Never blocks GLPI user requests.
- **GLPI Native Security**: Encrypted sink credentials via `Hooks::SECURED_CONFIGS`, fail-open `setup.php`, and zero external PHP runtime dependencies.

## Quick Start

1. Copy `plugin/` into your GLPI plugins directory as `plugins/siembridge/`.
2. Enable **SIEM Bridge** in GLPI (*Setup > Plugins*).
3. Configure your target sink and credentials (stored encrypted via GLPI's `Hooks::SECURED_CONFIGS`).
4. Ensure GLPI external cron is running so the `siemflush` CronTask drains queued audit batches asynchronously.

## Running Tests Locally

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for f in plugin/tests/*_test.php; do php "$f" || exit 1; done
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security & Zero-Secret Model](docs/security.md)
- [SIEM Integrations (Dynatrace Grail, Wazuh, Splunk HEC, Microsoft Sentinel)](docs/integrations.md)
- [Roadmap](docs/roadmap.md)

## License

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE).
