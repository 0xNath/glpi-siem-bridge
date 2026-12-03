# Architecture

`glpi-siem-bridge` acts as a unified, fail-open security audit pipeline inside GLPI 11 & 12.

## Data Flow

```text
GLPI Core & Ecosystem Plugins
  ├─ glpi-core           (auth, profile/rights changes)
  ├─ glpi-documentaliste (RGPD/credential DLP blocks & approvals)
  ├─ glpi-vault          (secret create/reveal/rotate/revoke)
  ├─ glpi-hive           (n8n HITL approvals & tool calls)
  ├─ glpi-realtime       (WebSocket session revocations)
  ├─ glpi-chatbridge     (channel links & relay policy blocks)
  └─ glpi-runbooks       (automated runbook runs & gates)
            │
            ▼
  Collector::collect*()
            │
            ▼
  AuditEvent::__construct() ──▶ SecretScrubber (unconditional zero-secret gate)
            │
            ▼
  BatchQueue (in-memory / async queue, exponential backoff, bounded dead-letter)
            │
            ▼  (GLPI CronTask: siemflush)
  FormatterInterface (JsonFormatter | CefFormatter | SyslogRfc5424Formatter)
            │
            ▼
  SinkInterface (DynatraceGrailSink | HttpWebhookSink | FileJsonlSink)
```

## Design Principles

1. **Decoupled from GLPI Request Latency**: Events are normalized and queued immediately; network or disk delivery happens asynchronously via the `siemflush` CronTask (`CronFlush::drain()`).
2. **Fail-Open Everywhere**: Every boundary (`setup.php`, `Collector::dispatch()`, `BatchQueue::flushOnce()`, `CronFlush::cronSiemflush()`, and all `SinkInterface` implementations) catches `\Throwable` and degrades gracefully without interrupting GLPI.
3. **Strict Schema Normalization**: `AuditEvent` enforces typed fields, UTC ISO-8601 millisecond timestamps, UUIDv4 event IDs, ECS 8.x category/action/outcome semantics, and compliance tags (`NIS2-Art21`, `ISO27001-A.8.15`, `GDPR-Art32`, `EU-AI-Act-Art12`).
4. **Bounded Failure Handling**:
   - Retries follow exponential backoff: `delay = min(backoffMaxSeconds, backoffBaseSeconds * 2^(attempt - 1))`.
   - Non-retryable HTTP status codes (e.g. `400`, `401`, `403`) or events exceeding `maxRetries` transition to a bounded dead-letter ring (`maxDeadLetter`), preventing unbounded memory or disk growth during prolonged SIEM outages.
