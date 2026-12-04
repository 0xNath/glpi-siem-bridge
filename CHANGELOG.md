# Changelog

All notable changes to `glpi-siem-bridge` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-04

### Added
- **Tamper-Evident SHA-256 Audit Hash Chain (`HashChain`)**: Chains every normalized audit record with monotonic `seq`, `prev_hash`, `entry_hash = sha256(prev_hash || canonical_json(record))`, and optional HMAC-SHA256 seal (`chain_hmac`, stored via `Hooks::SECURED_CONFIGS`). Includes standalone deterministic `verifyChain(array $entries, ?string $hmacKey = null)` verifier detecting deletions, insertions, reorderings, payload tampering, and HMAC key mismatches with exact first corrupted sequence number & reason.
- **Compliance Control Mapping (`ComplianceMapper`)**: Automatically enriches audit events across 8 canonical security categories (`auth`, `privilege_change`, `secret_access`, `change_waiver`, `onboarding_revocation`, `ai_tool_call`, `config_change`, `cmdb_shadow_it`) with structured **NIS2** (Art. 21.2(a)-(j)), **ISO 27001:2022** (Annex A.5/A.8), and **SOC 2** (CC6/CC7) controls, plus per-framework readiness/coverage reporting.
- **Retention & Immutable Legal Hold Policy Engine (`RetentionPolicy`)**: Configurable per-category retention windows (default 365 days for security/NIS2 events, 90 days for operational events) and immutable Legal Hold flags preventing premature purge of incident/investigation records.
- **Native GLPI 11/12 Tabler Audit Explorer & Export UI (`front/audit.php`, `front/config.form.php`, `public/css/siembridge.css`, `public/js/siembridge.js`)**: Strict-CSP Tabler interface featuring multi-criteria audit filtering, Hash Chain Integrity status card ("Verified intact" vs "Tampering detected"), sink delivery health KPIs (Dynatrace Grail / Syslog / JSONL), compliance readiness summary, and RFC 4180 CSV export (`CsvExporter`) with strict CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Unit Tests**: Added `hash_chain_test.php`, `compliance_mapper_test.php`, `retention_policy_test.php`, and `csv_exporter_test.php`.

### Fixed
- GLPI 12 compatibility: guarded `Hooks::CSRF_COMPLIANT` and removed per-request `CronTask::register` from `plugin_init_siembridge()`.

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
