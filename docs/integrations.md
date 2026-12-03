# SIEM Integrations

`glpi-siem-bridge` supports push-based HTTPS ingestion and local file tailing for all major enterprise SIEM platforms.

---

## 1. Dynatrace Grail (Logs Ingest API v2)

Use `DynatraceGrailSink` with the native `/api/v2/logs/ingest` endpoint.

- **Endpoint**: `https://<environment-id>.live.dynatrace.com/api/v2/logs/ingest` (or ActiveGate `https://<activegate>:9999/e/<env-id>/api/v2/logs/ingest`)
- **Authentication Header**: `Authorization: Api-Token <token>`
- **Required Token Scope (Least Privilege)**:
  - **`logs.ingest`** — and **nothing else**! Do not grant `logs.read`, `DataExport`, or admin scopes to the GLPI ingest token.
- **Stored Key**: `dynatrace_api_token` (encrypted via `Hooks::SECURED_CONFIGS`)
- **DQL Query Example in Dynatrace Grail**:
  ```dql
  fetch logs
  | filter log.source == "glpi-siem-bridge"
  | filter event.outcome == "blocked" or loglevel in {"WARN", "ERROR", "SEVERE"}
  | sort timestamp desc
  ```

---

## 2. Wazuh (Local Agent JSONL or HTTP Forwarder)

### Option A: Local Wazuh Agent Tailing `FileJsonlSink` (Recommended)

Configure `FileJsonlSink` with `JsonFormatter` (`jsonArrayBatch: false`) writing to e.g. `/var/log/glpi/siem-audit.jsonl` (mode `0640`, group `wazuh`).

Add to `/var/ossec/etc/ossec.conf` on the GLPI host:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/glpi/siem-audit.jsonl</location>
</localfile>
```

Wazuh's built-in JSON decoder automatically parses `@timestamp`, `event.dataset`, `event.action`, `event.outcome`, `user.name`, `source.ip`, and `glpi.*` fields for custom rules in `/var/ossec/etc/rules/local_rules.xml`.

### Option B: Fluent Bit / Logstash HTTP Collector -> Wazuh Indexer

Configure `HttpWebhookSink` with `JsonFormatter` (`jsonArrayBatch: true` or `false`), HTTPS, and `Authorization: Bearer <collector-token>`.

---

## 3. Splunk HTTP Event Collector (HEC)

Use `HttpWebhookSink` with `JsonFormatter`:

- **Endpoint**: `https://<splunk-hec-host>:8088/services/collector/raw` (or `/services/collector/event` via an HEC wrapper)
- **Authentication Header**:
  - `authHeader`: `Authorization`
  - `authScheme`: `Splunk`
  - Resulting header: `Authorization: Splunk <hec-token>`
- **Required Splunk HEC Token Settings**:
  - **Source type**: `_json` (or `glpi:siem:audit`)
  - **Allowed Indexes**: Restrict token strictly to your dedicated security audit index (e.g. `sec_glpi_audit`).
  - **Indexer Acknowledgement**: Optional; `HttpWebhookSink` treats `200`/`202` as delivered and retries `429`/`5xx` with exponential backoff.
- **Stored Key**: `splunk_hec_token` (encrypted via `Hooks::SECURED_CONFIGS`)

---

## 4. Microsoft Sentinel (Logs Ingestion API / DCR)

Microsoft Sentinel's modern **Logs Ingestion API** replaces the legacy HTTP Data Collector API and uses a **Data Collection Endpoint (DCE)** + **Data Collection Rule (DCR)** + **Microsoft Entra ID** application.

- **Endpoint**:
  `https://<dce-name>.<region>-1.ingest.monitor.azure.com/dataCollectionRules/<dcr-immutable-id>/streams/Custom-GlpiSiemAudit_CL?api-version=2023-01-01`
- **Authentication Header**:
  - `authHeader`: `Authorization`
  - `authScheme`: `Bearer`
  - Token obtained from Microsoft Entra ID (`https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token`) with scope **`https://monitor.azure.com//.default`**.
- **Required Azure RBAC Role (Least Privilege)**:
  - Assign **`Monitoring Metrics Publisher`** to the Entra ID App Registration scoped **only to the target Data Collection Rule (DCR)** resource.
- **Formatter**: `JsonFormatter(jsonArrayBatch: true)` (Sentinel Logs Ingestion API expects a JSON array of records matching the DCR stream schema).
- **Stored Key**: `sentinel_bearer_token` (encrypted via `Hooks::SECURED_CONFIGS`)

---

## 5. Syslog (RFC 5424) & ArcSight CEF

For legacy SIEM collectors (QRadar, ArcSight, rsyslog, LogRhythm):

- Use `CefFormatter` for `CEF:0|0xNath|glpi-siem-bridge|0.1.0|...` lines.
- Use `SyslogRfc5424Formatter` for `<PRI>1 TIMESTAMP HOST APP PROCID MSGID [glpi@32473 ...] MSG` lines (default facility `10` / `authpriv`).
- Pair either formatter with `FileJsonlSink` + local `rsyslog` `imfile` TLS forwarding (`omfwd` over TLS 1.3) or `HttpWebhookSink`.
