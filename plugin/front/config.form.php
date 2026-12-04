<?php

declare(strict_types=1);

/**
 * Native GLPI 11/12 Tabler Configuration Form for SIEM Bridge.
 *
 * All sink tokens and HMAC keys are persisted via GLPI Hooks::SECURED_CONFIGS
 * and never echoed back into rendered HTML. Strict CSP compliant.
 */

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
$inGlpi = is_file($glpiIncludes);
if ($inGlpi) {
    require_once $glpiIncludes;
    if (class_exists('Session')) {
        \Session::checkRight('config', UPDATE);
    }
} else {
    require_once dirname(__DIR__) . '/tests/bootstrap.php';
}

use GlpiPlugin\SiemBridge\Config;

$esc = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$savedBanner = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $inGlpi && class_exists('Config')) {
    $updates = [];
    foreach (array_keys(Config::defaults()) as $key) {
        if (isset($_POST[$key]) && is_string($_POST[$key])) {
            $updates[$key] = trim($_POST[$key]);
        }
    }
    // Checkboxes default to '0' when unchecked
    foreach (['enabled', 'verify_tls', 'hash_chain_enabled', 'compliance_auto_enrich'] as $boolKey) {
        $updates[$boolKey] = isset($_POST[$boolKey]) ? '1' : '0';
    }
    // Only update secured secrets when a non-empty replacement value is provided
    foreach (Config::SECURED_KEYS as $secretKey) {
        if (isset($_POST[$secretKey]) && is_string($_POST[$secretKey]) && trim($_POST[$secretKey]) !== '') {
            $updates[$secretKey] = trim($_POST[$secretKey]);
        }
    }

    \Config::setConfigurationValues(Config::CONTEXT, $updates);
    $savedBanner = true;
}

$cfg = Config::defaults();
if ($inGlpi && class_exists('Config')) {
    /** @var array<string, string> $stored */
    $stored = \Config::getConfigurationValues(Config::CONTEXT);
    $cfg = array_merge($cfg, $stored);
}

$csrfToken = ($inGlpi
    && (!defined('GLPI_VERSION') || version_compare((string) GLPI_VERSION, '12.0.0', '<'))
    && class_exists('Session')
    && method_exists('Session', 'getNewCSRFToken'))
    ? (string) \Session::getNewCSRFToken()
    : '';

if ($inGlpi && class_exists('Html')) {
    \Html::header('SIEM Bridge — Configuration', $_SERVER['PHP_SELF'] ?? 'config.form.php', 'config', 'siembridge');
}
?>
<div class="siembridge-page">
    <div class="siembridge-header">
        <div>
            <h1 class="siembridge-title">
                <i class="ti ti-plug-connected"></i>
                <span>SIEM Bridge — Configuration</span>
                <span class="badge bg-azure-lt">v<?php echo $esc(defined('PLUGIN_SIEMBRIDGE_VERSION') ? PLUGIN_SIEMBRIDGE_VERSION : '0.2.0'); ?></span>
            </h1>
            <p class="siembridge-subtitle">
                Configure SIEM sinks, encrypted credentials (GLPI SECURED_CONFIGS), SHA-256 hash chain sealing, and retention windows.
            </p>
        </div>
        <div class="d-flex gap-2">
            <a href="audit.php" class="btn btn-outline-primary">
                <i class="ti ti-shield-lock me-1"></i> Open Audit Explorer
            </a>
        </div>
    </div>

    <?php if ($savedBanner): ?>
        <div class="alert alert-success" role="alert">
            <i class="ti ti-check me-1"></i> SIEM Bridge configuration saved.
        </div>
    <?php endif; ?>

    <form method="post" action="">
        <?php if ($csrfToken !== ''): ?>
            <input type="hidden" name="_glpi_csrf_token" value="<?php echo $esc($csrfToken); ?>">
        <?php endif; ?>

        <div class="card mb-3">
            <div class="card-header">
                <h3 class="card-title"><i class="ti ti-send me-1"></i> Sink &amp; Delivery Settings</h3>
            </div>
            <div class="card-body">
                <div class="row g-3">
                    <div class="col-md-4">
                        <label class="form-check form-switch mt-2">
                            <input class="form-check-input" type="checkbox" name="enabled" value="1"<?php echo ($cfg['enabled'] ?? '0') === '1' ? ' checked' : ''; ?>>
                            <span class="form-check-label">Enable SIEM Bridge export</span>
                        </label>
                    </div>
                    <div class="col-md-4">
                        <label class="form-label" for="sb-sink-type">Active Sink</label>
                        <select class="form-select" id="sb-sink-type" name="sink_type" data-siembridge-sink-select>
                            <option value="file_jsonl"<?php echo ($cfg['sink_type'] ?? '') === 'file_jsonl' ? ' selected' : ''; ?>>Local JSONL File (Wazuh / Filebeat)</option>
                            <option value="dynatrace_grail"<?php echo ($cfg['sink_type'] ?? '') === 'dynatrace_grail' ? ' selected' : ''; ?>>Dynatrace Grail (/api/v2/logs/ingest)</option>
                            <option value="http_webhook"<?php echo ($cfg['sink_type'] ?? '') === 'http_webhook' ? ' selected' : ''; ?>>HTTP Webhook (Splunk HEC / Sentinel / Wazuh)</option>
                        </select>
                    </div>
                    <div class="col-md-4">
                        <label class="form-label" for="sb-formatter">Output Format</label>
                        <select class="form-select" id="sb-formatter" name="formatter">
                            <option value="json"<?php echo ($cfg['formatter'] ?? '') === 'json' ? ' selected' : ''; ?>>ECS / Grail JSON</option>
                            <option value="cef"<?php echo ($cfg['formatter'] ?? '') === 'cef' ? ' selected' : ''; ?>>ArcSight CEF:0</option>
                            <option value="syslog_rfc5424"<?php echo ($cfg['formatter'] ?? '') === 'syslog_rfc5424' ? ' selected' : ''; ?>>RFC 5424 Syslog</option>
                        </select>
                    </div>

                    <div class="col-12" data-sink-group="file_jsonl">
                        <label class="form-label" for="sb-jsonl-path">JSONL File Path</label>
                        <input class="form-control" id="sb-jsonl-path" type="text" name="file_jsonl_path" value="<?php echo $esc((string) ($cfg['file_jsonl_path'] ?? '')); ?>" placeholder="/var/log/glpi/siem-audit.jsonl">
                    </div>

                    <div class="col-md-6" data-sink-group="dynatrace_grail">
                        <label class="form-label" for="sb-dt-url">Dynatrace Environment URL</label>
                        <input class="form-control" id="sb-dt-url" type="url" name="dynatrace_url" value="<?php echo $esc((string) ($cfg['dynatrace_url'] ?? '')); ?>" placeholder="https://abc12345.live.dynatrace.com">
                    </div>
                    <div class="col-md-6" data-sink-group="dynatrace_grail">
                        <label class="form-label" for="sb-dt-token">Dynatrace API Token (logs.ingest, encrypted)</label>
                        <input class="form-control" id="sb-dt-token" type="password" name="dynatrace_api_token" value="" autocomplete="new-password" placeholder="Leave blank to keep existing token">
                    </div>

                    <div class="col-md-6" data-sink-group="http_webhook">
                        <label class="form-label" for="sb-wh-url">Webhook Endpoint URL (HTTPS)</label>
                        <input class="form-control" id="sb-wh-url" type="url" name="webhook_url" value="<?php echo $esc((string) ($cfg['webhook_url'] ?? '')); ?>" placeholder="https://siem.example.org/services/collector">
                    </div>
                    <div class="col-md-6" data-sink-group="http_webhook">
                        <label class="form-label" for="sb-wh-token">Webhook Auth Token (encrypted)</label>
                        <input class="form-control" id="sb-wh-token" type="password" name="webhook_auth_token" value="" autocomplete="new-password" placeholder="Leave blank to keep existing token">
                    </div>
                </div>
            </div>
        </div>

        <div class="card mb-3">
            <div class="card-header">
                <h3 class="card-title"><i class="ti ti-shield-check me-1"></i> Integrity, Compliance &amp; Retention</h3>
            </div>
            <div class="card-body">
                <div class="row g-3">
                    <div class="col-md-6">
                        <label class="form-check form-switch">
                            <input class="form-check-input" type="checkbox" name="hash_chain_enabled" value="1"<?php echo ($cfg['hash_chain_enabled'] ?? '1') === '1' ? ' checked' : ''; ?>>
                            <span class="form-check-label">Enable tamper-evident SHA-256 audit hash chain</span>
                        </label>
                    </div>
                    <div class="col-md-6">
                        <label class="form-check form-switch">
                            <input class="form-check-input" type="checkbox" name="compliance_auto_enrich" value="1"<?php echo ($cfg['compliance_auto_enrich'] ?? '1') === '1' ? ' checked' : ''; ?>>
                            <span class="form-check-label">Auto-enrich NIS2, ISO 27001:2022 &amp; SOC 2 controls</span>
                        </label>
                    </div>
                    <div class="col-md-6">
                        <label class="form-label" for="sb-hmac-key">Hash Chain HMAC-SHA256 Seal Key (encrypted via SECURED_CONFIGS)</label>
                        <input class="form-control" id="sb-hmac-key" type="password" name="chain_hmac_key" value="" autocomplete="new-password" placeholder="Leave blank to keep existing key">
                    </div>
                    <div class="col-md-3">
                        <label class="form-label" for="sb-ret-sec">Security / NIS2 Retention (days)</label>
                        <input class="form-control" id="sb-ret-sec" type="number" min="1" max="3650" name="retention_security_days" value="<?php echo (int) ($cfg['retention_security_days'] ?? 365); ?>">
                    </div>
                    <div class="col-md-3">
                        <label class="form-label" for="sb-ret-op">Operational Retention (days)</label>
                        <input class="form-control" id="sb-ret-op" type="number" min="1" max="3650" name="retention_operational_days" value="<?php echo (int) ($cfg['retention_operational_days'] ?? 90); ?>">
                    </div>
                </div>
            </div>
            <div class="card-footer d-flex justify-content-end">
                <button type="submit" class="btn btn-primary">
                    <i class="ti ti-device-floppy me-1"></i> Save Configuration
                </button>
            </div>
        </div>
    </form>
</div>
<?php
if ($inGlpi && class_exists('Html')) {
    \Html::footer();
}
