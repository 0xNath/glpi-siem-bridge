# Changelog

All notable changes to `glpi-siem-bridge` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-04

### Added
- GLPI 11 & 12 plugin skeleton (`siembridge`, PHP >= 8.2, `GPL-3.0-or-later`) with fail-open `setup.php` and `Hooks::SECURED_CONFIGS` credential encryption.
- Unified, NIS2/ISO-27001-ready `AuditEvent` schema (`v1.0.0`) with unconditional `SecretScrubber` zero-secret enforcement (sensitive key redaction + token/key/JWT/PEM/URL-credential pattern scrubbing).
- `Collector` normalizers for GLPI core (auth & profile/rights changes), `glpi-documentaliste` (RGPD/credential DLP blocks & approvals), `glpi-vault` (secret lifecycle), `glpi-hive` (n8n HITL approvals & tool calls), `glpi-realtime` (WebSocket session revocations), `glpi-chatbridge`, and `glpi-runbooks`.
- Output formatters:
  - `JsonFormatter` (ECS 8.x / Dynatrace Grail compatible JSON array & NDJSON).
  - `CefFormatter` (ArcSight CEF:0 with full header & extension escaping).
  - `SyslogRfc5424Formatter` (RFC 5424 with PRI calculation & SD-PARAM escaping).
- Fail-open delivery sinks:
  - `HttpWebhookSink` (HTTPS & TLS verification by default, customizable auth schemes for Splunk HEC, Sentinel, Wazuh/Fluentd).
  - `DynatraceGrailSink` (`/api/v2/logs/ingest` with `Authorization: Api-Token` and least-privilege `logs.ingest` scope).
  - `FileJsonlSink` (append-only `LOCK_EX` JSONL with optional size rotation and `0640` permissions).
- `BatchQueue` & `CronFlush` (`siemflush` CronTask) with exponential backoff, configurable retries, and bounded dead-letter eviction.
- Comprehensive PHP unit test suite (`plugin/tests/*_test.php`) and pinned GitHub Actions CI matrix (PHP 8.2, 8.3, 8.4).
- Architecture, security, integration (Dynatrace Grail, Wazuh, Splunk HEC, Microsoft Sentinel), and roadmap documentation.
