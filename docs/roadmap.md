# Roadmap

## v0.1.0 (Current)
- Core plugin skeleton for GLPI 11 & 12 (`siembridge`, `Hooks::SECURED_CONFIGS`, fail-open `setup.php`).
- Unified `AuditEvent` schema (`v1.0.0`) with unconditional `SecretScrubber`.
- `Collector` normalizers for GLPI core, `glpi-documentaliste`, `glpi-vault`, `glpi-hive`, `glpi-realtime`, `glpi-chatbridge`, and `glpi-runbooks`.
- `JsonFormatter`, `CefFormatter`, and `SyslogRfc5424Formatter`.
- `HttpWebhookSink`, `DynatraceGrailSink`, `FileJsonlSink`, `BatchQueue` (exponential backoff + dead-letter cap), and `CronFlush` (`siemflush`).

## v0.2.0 (Planned)
- Persistent SQL queue backing (`glpi_plugin_siembridge_queue` and `glpi_plugin_siembridge_deadletters`) with automatic migration in `hook.php`.
- GLPI Configuration UI tab under *Setup > General* with "Test Connection" button and dead-letter inspection view.
- Automatic Microsoft Entra ID OAuth2 client-credentials token refresh for Microsoft Sentinel DCR ingestion.
- Native GLPI core hook listeners (`item_add`, `item_update`, `item_purge`, login/logout events) wired directly into `Collector`.

## v0.3.0 (Planned)
- Multi-sink fan-out (e.g. local `FileJsonlSink` + remote `DynatraceGrailSink` simultaneously with independent queues).
- Optional HMAC-SHA256 webhook payload signing (`X-GLPI-SIEM-Signature-256`) using `webhook_signing_secret`.
- Pre-built Wazuh decoder/rule packs, Dynatrace Grail DQL dashboards, and Sentinel KQL analytics rules.
