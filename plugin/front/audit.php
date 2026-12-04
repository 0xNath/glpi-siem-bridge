<?php

declare(strict_types=1);

/**
 * Native GLPI 11/12 Tabler Audit Explorer & CSV Export UI.
 *
 * Strict CSP compliant: zero inline scripts, zero inline styles, zero inline event handlers.
 */

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
$inGlpi = is_file($glpiIncludes);
if ($inGlpi) {
    require_once $glpiIncludes;
    if (class_exists('Session')) {
        \Session::checkRight('config', READ);
    }
} else {
    require_once dirname(__DIR__) . '/tests/bootstrap.php';
}

use GlpiPlugin\SiemBridge\ComplianceMapper;
use GlpiPlugin\SiemBridge\Config;
use GlpiPlugin\SiemBridge\CsvExporter;
use GlpiPlugin\SiemBridge\HashChain;
use GlpiPlugin\SiemBridge\RetentionPolicy;

$cfg = Config::defaults();
if ($inGlpi && class_exists('Config')) {
    /** @var array<string, string> $stored */
    $stored = \Config::getConfigurationValues(Config::CONTEXT);
    $cfg = array_merge($cfg, $stored);
}

$esc = static fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

// Load chained entries from configured JSONL file if present
$entries = [];
$jsonlPath = trim((string) ($cfg['file_jsonl_path'] ?? ''));
if ($jsonlPath !== '' && is_file($jsonlPath) && is_readable($jsonlPath)) {
    $lines = @file($jsonlPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (is_array($lines)) {
        $seqCounter = 0;
        foreach ($lines as $line) {
            try {
                $decoded = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
                if (!is_array($decoded)) {
                    continue;
                }
                if (isset($decoded['seq'], $decoded['prev_hash'], $decoded['record'], $decoded['entry_hash'])) {
                    $entries[] = $decoded;
                } else {
                    // Wrap legacy unchained JSONL records for display without breaking chain verification
                    $seqCounter++;
                    $entries[] = [
                        'seq'        => $seqCounter,
                        'prev_hash'  => HashChain::GENESIS_HASH,
                        'record'     => $decoded,
                        'entry_hash' => HashChain::computeEntryHash(HashChain::GENESIS_HASH, $decoded),
                    ];
                }
            } catch (\Throwable) {
                // Fail-open on malformed lines
            }
        }
    }
}

$hmacKey = is_string($cfg['chain_hmac_key'] ?? null) && $cfg['chain_hmac_key'] !== ''
    ? (string) $cfg['chain_hmac_key']
    : null;
$chainStatus = HashChain::verifyChain($entries, $hmacKey);

$retentionPolicy = new RetentionPolicy(
    securityDays: max(1, (int) ($cfg['retention_security_days'] ?? RetentionPolicy::DEFAULT_SECURITY_DAYS)),
    operationalDays: max(1, (int) ($cfg['retention_operational_days'] ?? RetentionPolicy::DEFAULT_OPERATIONAL_DAYS)),
);

// Extract filter parameters
$filterSource    = isset($_GET['source_plugin']) && is_string($_GET['source_plugin']) ? trim($_GET['source_plugin']) : '';
$filterSeverity  = isset($_GET['severity']) && is_string($_GET['severity']) ? strtolower(trim($_GET['severity'])) : '';
$filterFramework = isset($_GET['framework']) && is_string($_GET['framework']) ? strtoupper(trim($_GET['framework'])) : '';
$filterActor     = isset($_GET['actor']) && is_string($_GET['actor']) ? trim($_GET['actor']) : '';
$filterDateFrom  = isset($_GET['date_from']) && is_string($_GET['date_from']) ? trim($_GET['date_from']) : '';
$filterDateTo    = isset($_GET['date_to']) && is_string($_GET['date_to']) ? trim($_GET['date_to']) : '';

$filteredEntries = [];
foreach ($entries as $entry) {
    $rec = isset($entry['record']) && is_array($entry['record']) ? $entry['record'] : $entry;

    $source = is_string($rec['source_plugin'] ?? null) ? $rec['source_plugin'] : '';
    $severity = is_string($rec['severity'] ?? null) ? strtolower($rec['severity']) : '';
    $actor = is_string($rec['actor_name'] ?? null) ? $rec['actor_name'] : '';
    $timestamp = is_string($rec['timestamp'] ?? null) ? $rec['timestamp'] : '';
    $tags = is_array($rec['compliance_tags'] ?? null) ? $rec['compliance_tags'] : [];

    if ($filterSource !== '' && $source !== $filterSource) {
        continue;
    }
    if ($filterSeverity !== '' && $severity !== $filterSeverity) {
        continue;
    }
    if ($filterActor !== '' && !str_contains(strtolower($actor), strtolower($filterActor))) {
        continue;
    }
    if ($filterFramework !== '') {
        $hasFw = false;
        foreach ($tags as $tag) {
            if (is_string($tag) && str_contains(strtoupper($tag), $filterFramework)) {
                $hasFw = true;
                break;
            }
        }
        if (!$hasFw) {
            continue;
        }
    }
    if ($filterDateFrom !== '' && $timestamp !== '' && substr($timestamp, 0, 10) < $filterDateFrom) {
        continue;
    }
    if ($filterDateTo !== '' && $timestamp !== '' && substr($timestamp, 0, 10) > $filterDateTo) {
        continue;
    }

    $filteredEntries[] = $entry;
}

// Handle CSV export with strict formula-injection neutralization
if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="glpi-siem-audit.csv"');
    header('X-Content-Type-Options: nosniff');
    echo CsvExporter::export($filteredEntries);
    exit;
}

$recordsForCompliance = array_map(
    static fn (array $e): array => (isset($e['record']) && is_array($e['record'])) ? $e['record'] : $e,
    $filteredEntries
);
$complianceReport = ComplianceMapper::generateReadinessReport($recordsForCompliance);

$exportQuery = http_build_query(array_filter([
    'export'        => 'csv',
    'source_plugin' => $filterSource,
    'severity'      => $filterSeverity,
    'framework'     => $filterFramework,
    'actor'         => $filterActor,
    'date_from'     => $filterDateFrom,
    'date_to'       => $filterDateTo,
], static fn (string $v): bool => $v !== ''));

$sinkType = (string) ($cfg['sink_type'] ?? 'file_jsonl');
$sinkEnabled = ($cfg['enabled'] ?? '0') === '1';

if ($inGlpi && class_exists('Html')) {
    \Html::header('SIEM Bridge — Audit Explorer', $_SERVER['PHP_SELF'] ?? 'audit.php', 'config', 'siembridge');
}
?>
<div class="siembridge-page">
    <div class="siembridge-header">
        <div>
            <h1 class="siembridge-title">
                <i class="ti ti-shield-lock"></i>
                <span>SIEM Bridge — Audit Explorer</span>
                <span class="badge bg-azure-lt">v<?php echo $esc(defined('PLUGIN_SIEMBRIDGE_VERSION') ? PLUGIN_SIEMBRIDGE_VERSION : '0.2.0'); ?></span>
            </h1>
            <p class="siembridge-subtitle">
                Tamper-evident SHA-256 hash-chained audit trail, NIS2 / ISO 27001:2022 / SOC 2 compliance telemetry, and sink health.
            </p>
        </div>
        <div class="d-flex gap-2">
            <a href="config.form.php" class="btn btn-outline-secondary">
                <i class="ti ti-settings me-1"></i> Configuration
            </a>
            <a href="?<?php echo $esc($exportQuery); ?>" class="btn btn-primary">
                <i class="ti ti-download me-1"></i> Export CSV
            </a>
        </div>
    </div>

    <!-- KPI Cards: Hash Chain Integrity & Sink Delivery Health -->
    <div class="siembridge-kpi-grid">
        <div class="card siembridge-kpi-card <?php echo $chainStatus['valid'] ? 'siembridge-kpi-card--intact' : 'siembridge-kpi-card--tampered'; ?>">
            <div class="card-body">
                <div class="d-flex align-items-center justify-content-between mb-2">
                    <span class="text-secondary small fw-semibold">Hash Chain Integrity</span>
                    <?php if ($chainStatus['valid']): ?>
                        <span class="badge bg-success-lt text-success">
                            <i class="ti ti-shield-check me-1"></i> Verified intact
                        </span>
                    <?php else: ?>
                        <span class="badge bg-danger-lt text-danger">
                            <i class="ti ti-shield-x me-1"></i> Tampering detected
                        </span>
                    <?php endif; ?>
                </div>
                <div class="siembridge-kpi-value">
                    <?php echo (int) $chainStatus['checked_count']; ?> verified
                </div>
                <div class="siembridge-kpi-meta">
                    <?php if ($chainStatus['valid']): ?>
                        Head seq #<?php echo (int) $chainStatus['head_seq']; ?>
                        <?php echo $chainStatus['hmac_verified'] ? ' · HMAC-SHA256 sealed' : ' · SHA-256 chain'; ?>
                    <?php else: ?>
                        First error at seq #<?php echo (int) ($chainStatus['first_error_seq'] ?? 0); ?>:
                        <?php echo $esc((string) ($chainStatus['reason'] ?? 'unknown')); ?>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <div class="card siembridge-kpi-card">
            <div class="card-body">
                <div class="d-flex align-items-center justify-content-between mb-2">
                    <span class="text-secondary small fw-semibold">Dynatrace Grail Sink</span>
                    <span class="badge <?php echo ($sinkEnabled && $sinkType === 'dynatrace_grail') ? 'bg-success-lt text-success' : 'bg-secondary-lt'; ?>">
                        <?php echo ($sinkEnabled && $sinkType === 'dynatrace_grail') ? 'Active' : 'Standby'; ?>
                    </span>
                </div>
                <div class="siembridge-kpi-value">
                    <?php echo trim((string) ($cfg['dynatrace_url'] ?? '')) !== '' ? 'Configured' : 'Unconfigured'; ?>
                </div>
                <div class="siembridge-kpi-meta">
                    Endpoint: /api/v2/logs/ingest · Batch: <?php echo (int) ($cfg['batch_size'] ?? 50); ?>
                </div>
            </div>
        </div>

        <div class="card siembridge-kpi-card">
            <div class="card-body">
                <div class="d-flex align-items-center justify-content-between mb-2">
                    <span class="text-secondary small fw-semibold">Syslog / Webhook Sink</span>
                    <span class="badge <?php echo ($sinkEnabled && $sinkType === 'http_webhook') ? 'bg-success-lt text-success' : 'bg-secondary-lt'; ?>">
                        <?php echo ($sinkEnabled && $sinkType === 'http_webhook') ? 'Active' : 'Standby'; ?>
                    </span>
                </div>
                <div class="siembridge-kpi-value">
                    <?php echo $esc(strtoupper((string) ($cfg['formatter'] ?? 'json'))); ?>
                </div>
                <div class="siembridge-kpi-meta">
                    Max retries: <?php echo (int) ($cfg['max_retries'] ?? 5); ?> · Dead-letter cap: <?php echo (int) ($cfg['max_dead_letter'] ?? 500); ?>
                </div>
            </div>
        </div>

        <div class="card siembridge-kpi-card">
            <div class="card-body">
                <div class="d-flex align-items-center justify-content-between mb-2">
                    <span class="text-secondary small fw-semibold">JSONL Queue &amp; Retention</span>
                    <span class="badge <?php echo ($sinkEnabled && $sinkType === 'file_jsonl') ? 'bg-success-lt text-success' : 'bg-info-lt text-info'; ?>">
                        <?php echo count($entries); ?> events
                    </span>
                </div>
                <div class="siembridge-kpi-value">
                    <?php echo (int) ($cfg['retention_security_days'] ?? 365); ?>d / <?php echo (int) ($cfg['retention_operational_days'] ?? 90); ?>d
                </div>
                <div class="siembridge-kpi-meta">
                    Security (NIS2) / Operational retention windows
                </div>
            </div>
        </div>
    </div>

    <!-- Compliance Readiness Summary -->
    <div class="siembridge-compliance-grid">
        <?php
        $fwLabels = [
            ComplianceMapper::FRAMEWORK_NIS2     => 'NIS2 (Art. 21.2)',
            ComplianceMapper::FRAMEWORK_ISO27001 => 'ISO 27001:2022 (A.5/A.8)',
            ComplianceMapper::FRAMEWORK_SOC2     => 'SOC 2 (CC6/CC7)',
        ];
        foreach ($fwLabels as $fwKey => $fwTitle):
            $fwData = $complianceReport['frameworks'][$fwKey] ?? ['covered_count' => 0, 'total_controls' => 0, 'coverage_percent' => 0.0];
            $pct = (float) $fwData['coverage_percent'];
            $fillClass = $pct >= 70.0 ? 'siembridge-progress-fill--high' : ($pct >= 30.0 ? 'siembridge-progress-fill--mid' : '');
        ?>
            <div class="card">
                <div class="card-body py-3">
                    <div class="d-flex justify-content-between align-items-center">
                        <span class="fw-semibold small"><?php echo $esc($fwTitle); ?></span>
                        <span class="badge bg-primary-lt"><?php echo number_format($pct, 1); ?>%</span>
                    </div>
                    <div class="siembridge-progress-track">
                        <div class="siembridge-progress-fill <?php echo $esc($fillClass); ?>" data-siembridge-progress="<?php echo $esc((string) $pct); ?>"></div>
                    </div>
                    <div class="siembridge-kpi-meta">
                        <?php echo (int) $fwData['covered_count']; ?> / <?php echo (int) $fwData['total_controls']; ?> controls evidenced
                    </div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

    <!-- Filter Form -->
    <div class="card mb-3">
        <div class="card-header">
            <h3 class="card-title"><i class="ti ti-filter me-1"></i> Audit Filters</h3>
        </div>
        <div class="card-body">
            <form method="get" action="" class="siembridge-filter-grid">
                <div>
                    <label class="form-label" for="sb-source">Source Plugin</label>
                    <select class="form-select" id="sb-source" name="source_plugin">
                        <option value="">All sources</option>
                        <?php foreach (['glpi-core', 'glpi-documentaliste', 'glpi-vault', 'glpi-hive', 'glpi-realtime', 'glpi-chatbridge', 'glpi-runbooks'] as $src): ?>
                            <option value="<?php echo $esc($src); ?>"<?php echo $filterSource === $src ? ' selected' : ''; ?>>
                                <?php echo $esc($src); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sb-severity">Severity</label>
                    <select class="form-select" id="sb-severity" name="severity">
                        <option value="">All severities</option>
                        <?php foreach (['alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'] as $sev): ?>
                            <option value="<?php echo $esc($sev); ?>"<?php echo $filterSeverity === $sev ? ' selected' : ''; ?>>
                                <?php echo $esc(ucfirst($sev)); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sb-framework">Compliance Framework</label>
                    <select class="form-select" id="sb-framework" name="framework">
                        <option value="">All frameworks</option>
                        <?php foreach (['NIS2' => 'NIS2', 'ISO27001' => 'ISO 27001:2022', 'SOC2' => 'SOC 2', 'GDPR' => 'GDPR', 'EU-AI-ACT' => 'EU AI Act'] as $fwVal => $fwLabel): ?>
                            <option value="<?php echo $esc($fwVal); ?>"<?php echo $filterFramework === $fwVal ? ' selected' : ''; ?>>
                                <?php echo $esc($fwLabel); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sb-actor">Actor</label>
                    <input class="form-control" id="sb-actor" type="text" name="actor" value="<?php echo $esc($filterActor); ?>" placeholder="Username...">
                </div>
                <div>
                    <label class="form-label" for="sb-date-from">Date From</label>
                    <input class="form-control" id="sb-date-from" type="date" name="date_from" value="<?php echo $esc($filterDateFrom); ?>">
                </div>
                <div>
                    <label class="form-label" for="sb-date-to">Date To</label>
                    <input class="form-control" id="sb-date-to" type="date" name="date_to" value="<?php echo $esc($filterDateTo); ?>">
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary">
                        <i class="ti ti-search me-1"></i> Filter
                    </button>
                    <button type="button" class="btn btn-outline-secondary" data-siembridge-reset-filters data-reset-url="audit.php">
                        Reset
                    </button>
                </div>
            </form>
        </div>
    </div>

    <!-- Audit Log Table -->
    <div class="card">
        <div class="card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
            <h3 class="card-title mb-0">
                <i class="ti ti-list-details me-1"></i>
                Audit Records (<span data-siembridge-visible-count><?php echo count($filteredEntries); ?></span>)
            </h3>
            <div class="ms-auto">
                <input type="search" class="form-control form-control-sm" placeholder="Quick search loaded rows..." data-siembridge-quick-search>
            </div>
        </div>
        <div class="siembridge-table-wrap">
            <table class="table table-vcenter table-hover card-table siembridge-audit-table">
                <thead>
                    <tr>
                        <th>Seq</th>
                        <th>Timestamp (UTC)</th>
                        <th>Source</th>
                        <th>Severity</th>
                        <th>Category / Action</th>
                        <th>Actor</th>
                        <th>Compliance Tags</th>
                        <th>Retention / Hold</th>
                        <th>Entry Hash</th>
                    </tr>
                </thead>
                <tbody data-siembridge-audit-tbody>
                    <?php if ($filteredEntries === []): ?>
                        <tr>
                            <td colspan="9" class="siembridge-empty-state">
                                <i class="ti ti-inbox fs-2 d-block mb-1"></i>
                                No audit records match the current filters.
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($filteredEntries as $entry):
                            $rec = isset($entry['record']) && is_array($entry['record']) ? $entry['record'] : $entry;
                            $seq = (int) ($entry['seq'] ?? 0);
                            $ts = is_string($rec['timestamp'] ?? null) ? $rec['timestamp'] : '';
                            $src = is_string($rec['source_plugin'] ?? null) ? $rec['source_plugin'] : 'glpi-core';
                            $sev = is_string($rec['severity'] ?? null) ? strtolower($rec['severity']) : 'info';
                            $cat = is_string($rec['category'] ?? null) ? $rec['category'] : 'audit';
                            $act = is_string($rec['action'] ?? null) ? $rec['action'] : '';
                            $actor = is_string($rec['actor_name'] ?? null) ? $rec['actor_name'] : 'system';
                            $msg = is_string($rec['message'] ?? null) ? $rec['message'] : '';
                            $tags = is_array($rec['compliance_tags'] ?? null) ? $rec['compliance_tags'] : [];
                            $hash = is_string($entry['entry_hash'] ?? null) ? $entry['entry_hash'] : '';
                            $isHeld = $retentionPolicy->isUnderLegalHold($entry);
                            $retDays = $retentionPolicy->getRetentionDays($cat);

                            $sevClass = match ($sev) {
                                'alert', 'critical', 'error' => 'bg-danger-lt text-danger',
                                'warning'                    => 'bg-warning-lt text-warning',
                                'notice'                     => 'bg-info-lt text-info',
                                default                      => 'bg-secondary-lt',
                            };
                            $searchBlob = implode(' ', [$src, $sev, $cat, $act, $actor, $msg, implode(' ', array_map('strval', $tags))]);
                        ?>
                            <tr data-siembridge-row data-search-text="<?php echo $esc($searchBlob); ?>">
                                <td class="siembridge-hash-mono">#<?php echo $seq; ?></td>
                                <td class="text-nowrap"><?php echo $esc($ts); ?></td>
                                <td><span class="badge bg-azure-lt"><?php echo $esc($src); ?></span></td>
                                <td><span class="badge <?php echo $esc($sevClass); ?>"><?php echo $esc(strtoupper($sev)); ?></span></td>
                                <td>
                                    <div class="fw-semibold"><?php echo $esc($cat); ?> / <?php echo $esc($act); ?></div>
                                    <div class="text-secondary small"><?php echo $esc($msg); ?></div>
                                </td>
                                <td><?php echo $esc($actor); ?></td>
                                <td>
                                    <div class="siembridge-tag-list">
                                        <?php foreach (array_slice($tags, 0, 5) as $tag): ?>
                                            <span class="badge bg-purple-lt"><?php echo $esc((string) $tag); ?></span>
                                        <?php endforeach; ?>
                                    </div>
                                </td>
                                <td>
                                    <?php if ($isHeld): ?>
                                        <span class="badge bg-danger-lt text-danger"><i class="ti ti-lock me-1"></i> Legal Hold</span>
                                    <?php else: ?>
                                        <span class="badge bg-secondary-lt"><?php echo $retDays; ?>d</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if ($hash !== ''): ?>
                                        <span class="siembridge-hash-mono"><?php echo $esc(substr($hash, 0, 12)); ?>...</span>
                                        <button type="button" class="btn btn-sm btn-outline-secondary siembridge-copy-btn" data-siembridge-copy-hash="<?php echo $esc($hash); ?>">
                                            Copy
                                        </button>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>
<?php
if ($inGlpi && class_exists('Html')) {
    \Html::footer();
}
