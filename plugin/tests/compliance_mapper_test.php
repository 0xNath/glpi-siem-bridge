<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\ComplianceMapper;
use GlpiPlugin\SiemBridge\SecretScrubber;

$t = new TestRunner();

// 1. All 8 canonical categories map to NIS2, ISO 27001:2022, and SOC 2 controls
$expectedCategories = [
    ComplianceMapper::CATEGORY_AUTH,
    ComplianceMapper::CATEGORY_PRIVILEGE_CHANGE,
    ComplianceMapper::CATEGORY_SECRET_ACCESS,
    ComplianceMapper::CATEGORY_CHANGE_WAIVER,
    ComplianceMapper::CATEGORY_ONBOARDING_REVOCATION,
    ComplianceMapper::CATEGORY_AI_TOOL_CALL,
    ComplianceMapper::CATEGORY_CONFIG_CHANGE,
    ComplianceMapper::CATEGORY_CMDB_SHADOW_IT,
];

$t->assertSame(8, count(ComplianceMapper::supportedCategories()), '8 canonical compliance categories');

foreach ($expectedCategories as $cat) {
    $mapped = ComplianceMapper::mapCategory($cat);
    $t->assertSame($cat, $mapped['canonical_category'], "canonical category for {$cat}");
    $t->assertTrue(count($mapped['nis2']) >= 1, "{$cat} maps to at least 1 NIS2 control");
    $t->assertTrue(count($mapped['iso27001']) >= 1, "{$cat} maps to at least 1 ISO 27001 control");
    $t->assertTrue(count($mapped['soc2']) >= 1, "{$cat} maps to at least 1 SOC 2 control");

    $tags = ComplianceMapper::tagsForCategory($cat);
    $t->assertTrue(count($tags) >= 3, "{$cat} produces combined compliance tags");
}

// 2. Legacy v0.1.0 category aliases resolve properly
$t->assertSame('auth', ComplianceMapper::normalizeCategory('authentication'), 'authentication -> auth');
$t->assertSame('privilege_change', ComplianceMapper::normalizeCategory('iam'), 'iam -> privilege_change');
$t->assertSame('secret_access', ComplianceMapper::normalizeCategory('secrets'), 'secrets -> secret_access');
$t->assertSame('ai_tool_call', ComplianceMapper::normalizeCategory('automation'), 'automation -> ai_tool_call');

// 3. Specific control assertions
$authTags = ComplianceMapper::tagsForCategory('auth');
$t->assertTrue(in_array('NIS2-Art21.2(j)', $authTags, true), 'auth includes NIS2-Art21.2(j)');
$t->assertTrue(in_array('ISO27001-A.8.5', $authTags, true), 'auth includes ISO27001-A.8.5');
$t->assertTrue(in_array('SOC2-CC6.1', $authTags, true), 'auth includes SOC2-CC6.1');

$secretTags = ComplianceMapper::tagsForCategory('secret_access');
$t->assertTrue(in_array('NIS2-Art21.2(h)', $secretTags, true), 'secret_access includes NIS2-Art21.2(h)');
$t->assertTrue(in_array('ISO27001-A.8.24', $secretTags, true), 'secret_access includes ISO27001-A.8.24');
$t->assertTrue(in_array('SOC2-CC6.7', $secretTags, true), 'secret_access includes SOC2-CC6.7');

// 4. Event enrichment preserves existing tags and SecretScrubber invariant
$rawEvent = new AuditEvent(
    sourcePlugin: 'glpi-vault',
    category: 'secret_access',
    action: 'secret.rotate',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_NOTICE,
    message: 'Rotated key',
    complianceTags: ['CUSTOM-TAG'],
    attributes: ['api_key' => 'super-secret-value', 'secret_id' => 'sec-42'],
);
$enriched = ComplianceMapper::enrichEvent($rawEvent);
$t->assertTrue(in_array('CUSTOM-TAG', $enriched->complianceTags, true), 'existing custom tag preserved');
$t->assertTrue(in_array('NIS2-Art21.2(h)', $enriched->complianceTags, true), 'NIS2 tag added');
$t->assertTrue(in_array('SOC2-CC6.7', $enriched->complianceTags, true), 'SOC 2 tag added');
$t->assertSame(SecretScrubber::REDACTED, $enriched->attributes['api_key'], 'SecretScrubber invariant preserved');
$t->assertSame('sec-42', $enriched->attributes['secret_id'], 'non-secret metadata preserved');

// 5. Readiness report with partial coverage vs full coverage
$partialEvents = [
    new AuditEvent('glpi-core', 'auth', 'user.login', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_INFO, 'Login'),
];
$partialReport = ComplianceMapper::generateReadinessReport($partialEvents);
$t->assertSame(1, $partialReport['total_events'], 'partial report has 1 event');
$t->assertTrue($partialReport['frameworks']['nis2']['coverage_percent'] > 0.0, 'partial NIS2 coverage > 0');
$t->assertTrue($partialReport['frameworks']['nis2']['coverage_percent'] < 100.0, 'partial NIS2 coverage < 100');
$t->assertTrue(count($partialReport['frameworks']['nis2']['uncovered_controls']) > 0, 'partial report lists uncovered controls');

// Full coverage across all 8 categories should reach 100% on NIS2 (a)-(j), ISO 27001, and SOC 2
$allCatEvents = [];
foreach ($expectedCategories as $cat) {
    $allCatEvents[] = new AuditEvent('glpi-core', $cat, $cat . '.event', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_INFO, 'Ev ' . $cat);
}
$fullReport = ComplianceMapper::generateReadinessReport($allCatEvents);
$t->assertSame(8, $fullReport['total_events'], 'full report has 8 events');
$t->assertSame(100.0, $fullReport['frameworks']['nis2']['coverage_percent'], 'all 8 categories achieve 100% NIS2 Art.21.2(a)-(j) coverage');
$t->assertSame(100.0, $fullReport['frameworks']['iso27001']['coverage_percent'], 'all 8 categories achieve 100% ISO 27001 catalog coverage');
$t->assertSame(100.0, $fullReport['frameworks']['soc2']['coverage_percent'], 'all 8 categories achieve 100% SOC 2 catalog coverage');
$t->assertSame([], $fullReport['frameworks']['nis2']['uncovered_controls'], 'zero uncovered NIS2 controls');

$t->finish('compliance_mapper_test');
