<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\RetentionPolicy;

$t = new TestRunner();

$now = 1796342400; // 2026-12-04T00:00:00Z
$policy = new RetentionPolicy(
    securityDays: 365,
    operationalDays: 90,
    categoryOverrides: ['cmdb_shadow_it' => 180],
    clock: static fn (): int => $now,
);

// 1. Retention windows per category
$t->assertSame(365, $policy->getRetentionDays('auth'), 'auth retention is 365d');
$t->assertSame(365, $policy->getRetentionDays('secret_access'), 'secret_access retention is 365d');
$t->assertSame(90, $policy->getRetentionDays('operational'), 'operational retention is 90d');
$t->assertSame(180, $policy->getRetentionDays('cmdb_shadow_it'), 'custom category override is 180d');
$t->assertSame(90, $policy->getRetentionDays('unknown_category'), 'unknown category falls back to operational 90d');

// 2. Expiration & purge eligibility
$recentOp = new AuditEvent(
    sourcePlugin: 'glpi-chatbridge',
    category: 'operational',
    action: 'relay.ok',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_INFO,
    message: 'Recent op event',
    timestamp: gmdate('Y-m-d\TH:i:s.000\Z', $now - (30 * 86400)),
);
$expiredOp = new AuditEvent(
    sourcePlugin: 'glpi-chatbridge',
    category: 'operational',
    action: 'relay.old',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_INFO,
    message: 'Expired op event',
    timestamp: gmdate('Y-m-d\TH:i:s.000\Z', $now - (120 * 86400)),
);
$retainedSec = new AuditEvent(
    sourcePlugin: 'glpi-core',
    category: 'auth',
    action: 'user.login',
    outcome: AuditEvent::OUTCOME_FAILURE,
    severity: AuditEvent::SEVERITY_WARNING,
    message: '200-day old security event',
    timestamp: gmdate('Y-m-d\TH:i:s.000\Z', $now - (200 * 86400)),
);
$expiredSecHeld = new AuditEvent(
    sourcePlugin: 'glpi-vault',
    category: 'secret_access',
    action: 'secret.reveal',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_NOTICE,
    message: '400-day old incident record',
    correlationId: 'INC-2025-999',
    eventId: 'evt-hold-001',
    timestamp: gmdate('Y-m-d\TH:i:s.000\Z', $now - (400 * 86400)),
);

$t->assertTrue(!$policy->isExpired($recentOp), '30d operational event not expired');
$t->assertTrue($policy->canPurge($expiredOp), '120d operational event is purgeable');
$t->assertTrue(!$policy->isExpired($retainedSec), '200d security event still within 365d window');
$t->assertTrue($policy->isExpired($expiredSecHeld), '400d security event is expired');
$t->assertTrue($policy->canPurge($expiredSecHeld), '400d security event purgeable before legal hold');

// 3. Immutable Legal Hold prevents premature purge
$placed = $policy->placeLegalHold(
    holdId: 'HOLD-INC-999',
    scopeType: 'correlation_id',
    scopeValue: 'INC-2025-999',
    reason: 'NIS2 incident investigation',
    placedBy: 'dpo-admin',
    immutable: true,
);
$t->assertTrue($placed, 'immutable legal hold placed');
$t->assertTrue($policy->isUnderLegalHold($expiredSecHeld), 'record matched by correlation_id legal hold');
$t->assertTrue(!$policy->canPurge($expiredSecHeld), 'legal hold blocks purge even when expired');

// Immutable hold cannot be released or overwritten
$t->assertTrue(!$policy->releaseLegalHold('HOLD-INC-999', 'attacker', 'trying to clear'), 'immutable legal hold rejects release');
$t->assertTrue(!$policy->placeLegalHold('HOLD-INC-999', 'event_id', 'other', 'overwrite', 'attacker', false), 'immutable legal hold cannot be overwritten');
$t->assertTrue($policy->isUnderLegalHold($expiredSecHeld), 'record remains protected after rejected release');

// Non-immutable hold can be released
$t->assertTrue($policy->placeLegalHold('HOLD-TEMP', 'event_id', $expiredOp->eventId, 'Temporary review', 'soc-analyst', false), 'mutable hold placed');
$t->assertTrue(!$policy->canPurge($expiredOp), 'mutable hold blocks purge while active');
$t->assertTrue($policy->releaseLegalHold('HOLD-TEMP', 'soc-lead', 'Review closed'), 'mutable hold released');
$t->assertTrue($policy->canPurge($expiredOp), 'record becomes purgeable after mutable hold release');

// 4. Inline legal_hold attribute also protects record
$inlineHeld = [
    'event_id'   => 'evt-inline-hold',
    'category'   => 'operational',
    'timestamp'  => gmdate('Y-m-d\TH:i:s.000\Z', $now - (500 * 86400)),
    'attributes' => ['legal_hold' => true],
];
$t->assertTrue($policy->isUnderLegalHold($inlineHeld), 'inline legal_hold attribute detected');
$t->assertTrue(!$policy->canPurge($inlineHeld), 'inline legal_hold blocks purge');

// 5. Batch evaluation partitions records cleanly
$batch = $policy->evaluateBatch([$recentOp, $expiredOp, $retainedSec, $expiredSecHeld, $inlineHeld]);
$t->assertSame(1, count($batch['purgeable']), '1 purgeable record');
$t->assertSame(2, count($batch['retained']), '2 retained records');
$t->assertSame(2, count($batch['held']), '2 held records');

$t->finish('retention_policy_test');
