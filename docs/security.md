# Security Model

## 1. Zero-Secret Export Invariant

Security logs must **never** become a secondary leak vector for credentials, tokens, or decrypted vault entries.

`SecretScrubber` runs unconditionally inside `AuditEvent::__construct()` on `message`, `actorName`, `targetId`, `correlationId`, and recursively across `attributes` (up to depth 12):

- **Sensitive Key Redaction**: Any key containing `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `apikey`, `authorization`, `auth_header`, `cookie`, `private_key`, `passphrase`, `credential`, `session_id`, `jwt`, `bearer`, `plaintext`, `decrypted`, `cipher_key`, `encryption_key`, `signing_key`, `client_secret`, `access_key`, `refresh_key`, `dsn`, `connection_string`, or `webhook_secret` is replaced with `[REDACTED]`.
  - Non-secret metadata suffixes (`_id`, `_uuid`, `_count`, `_type`, `_scope`, `_ttl`, `_expires_at`, `_revoked`, `_fingerprint`, `_hash_algo`) are preserved—except `session_id`, which is always redacted.
- **Value Pattern Scrubbing**: Even under benign field names, strings are scanned and scrubbed for:
  - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
  - Dynatrace API tokens (`dt0c01.*`, `dt0s01.*`)
  - Embedded `Bearer`, `Basic`, `Api-Token`, and `Splunk` authorization strings
  - GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
  - `sk-*` API keys
  - AWS access key IDs (`AKIA*`, `ASIA*`)
  - JWTs (`eyJ*.eyJ*.*`)
  - Inline URL credentials (`https://user:pass@host` -> `https://[REDACTED]@host`)

## 2. Encrypted Sink Credentials at Rest

All sink tokens and signing secrets are declared in `Config::SECURED_KEYS` and registered via GLPI's `Hooks::SECURED_CONFIGS` hook in `plugin/setup.php`:

- `webhook_auth_token`
- `dynatrace_api_token`
- `splunk_hec_token`
- `sentinel_bearer_token`
- `webhook_signing_secret`

GLPI automatically encrypts these values with its `GLPIKey` before storing them in `glpi_configs`.

## 3. Transport & Filesystem Hardening

- **HTTPS & TLS Verification by Default**: `HttpWebhookSink` and `DynatraceGrailSink` reject plain `http://` URLs by default and enforce `CURLOPT_SSL_VERIFYPEER = true` and `CURLOPT_SSL_VERIFYHOST = 2`. Redirects (`CURLOPT_FOLLOWLOCATION`) are disabled to prevent credential leakage across redirects.
- **Local File Sink Permissions**: `FileJsonlSink` creates parent directories with `0750`, writes with `LOCK_EX`, and sets new audit log files to `0640` so only the web/cron user and the local log shipper group can read them.
- **No Unbounded Queues**: `BatchQueue` enforces both `maxPending` and `maxDeadLetter` bounds to prevent disk/memory exhaustion attacks.

## 4. Compliance Mapping

Default compliance tags included on normalized events:

| Source | Compliance Frameworks |
| --- | --- |
| `glpi-core` (auth & IAM) | `NIS2-Art21`, `ISO27001-A.8.15`, `ISO27001-A.8.5` |
| `glpi-documentaliste` (DLP) | `GDPR-Art32`, `NIS2-Art21`, `ISO27001-A.8.12` |
| `glpi-vault` (secrets) | `NIS2-Art21`, `ISO27001-A.8.24`, `ISO27001-A.8.15` |
| `glpi-hive` (n8n HITL & AI) | `NIS2-Art21`, `ISO27001-A.8.15`, `EU-AI-Act-Art12` |
| `glpi-realtime` (sessions) | `NIS2-Art21`, `ISO27001-A.8.15`, `ISO27001-A.8.20` |
