<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\BatchQueue;
use GlpiPlugin\SiemBridge\Collector;
use GlpiPlugin\SiemBridge\SecretScrubber;

$t = new TestRunner();

$queue = new BatchQueue();
$collector = new Collector($queue);

// 1. GLPI core auth failure
$e1 = $collector->collectGlpiAuthOrRights(
    action: 'user.login',
    outcome: AuditEvent::OUTCOME_FAILURE,
    actorId: null,
    actorName: 'mallory',
    actorIp: '198.51.100.23',
    entityId: 0,
    context: ['auth_method' => 'ldap', 'password' => 'wrongpass123']
);
$t->assertSame(Collector::SOURCE_GLPI_CORE, $e1->sourcePlugin, 'core source plugin');
$t->assertSame('authentication', $e1->category, 'core auth category');
$t->assertSame(AuditEvent::SEVERITY_WARNING, $e1->severity, 'login failure is warning');
$t->assertSame(SecretScrubber::REDACTED, $e1->attributes['password'], 'password scrubbed in auth context');

// 2. GLPI core rights change
$e2 = $collector->collectGlpiAuthOrRights(
    action: 'profile.rights_update',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    actorId: 2,
    actorName: 'superadmin',
    actorIp: '10.0.0.5',
    entityId: 0,
    targetType: 'Profile',
    targetId: '4',
    context: ['profile_name' => 'Super-Admin']
);
$t->assertSame('iam', $e2->category, 'rights update categorized as iam');
$t->assertSame(AuditEvent::SEVERITY_NOTICE, $e2->severity, 'rights update is notice');

// 3. glpi-documentaliste RGPD/credential block
$e3 = $collector->collectDocumentalisteEvent(
    action: 'dlp.credential_block',
    outcome: AuditEvent::OUTCOME_BLOCKED,
    actorId: 12,
    actorName: 'tech1',
    entityId: 3,
    documentId: 'doc-778',
    context: ['rule' => 'rgpd_iban_and_secret', 'matched_token' => 'sk-proj-abcdefghijklmnopqrstuvwxyz1234']
);
$t->assertSame(Collector::SOURCE_DOCUMENTALISTE, $e3->sourcePlugin, 'documentaliste plugin');
$t->assertSame('dlp', $e3->category, 'dlp category');
$t->assertSame(AuditEvent::SEVERITY_WARNING, $e3->severity, 'dlp block is warning');
$t->assertTrue(in_array('GDPR-Art32', $e3->complianceTags, true), 'GDPR compliance tag present');
$t->assertSame(SecretScrubber::REDACTED, $e3->attributes['matched_token'], 'matched_token redacted');

// 4. glpi-vault secret reveal
$e4 = $collector->collectVaultEvent(
    action: 'secret.reveal',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    secretId: 'vault-901',
    actorId: 5,
    actorName: 'ops-lead',
    actorIp: '10.1.2.3',
    entityId: 1,
    context: ['reason' => 'incident INC-404', 'plaintext' => 'DO-NOT-EXPORT']
);
$t->assertSame(Collector::SOURCE_VAULT, $e4->sourcePlugin, 'vault plugin');
$t->assertSame('secrets', $e4->category, 'secrets category');
$t->assertSame('vault-901', $e4->targetId, 'vault targetId');
$t->assertSame(SecretScrubber::REDACTED, $e4->attributes['plaintext'], 'vault plaintext scrubbed');

// 5. glpi-hive n8n HITL approval
$e5 = $collector->collectHiveEvent(
    action: 'hitl.approval_granted',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    actorId: 8,
    actorName: 'approver',
    entityId: 2,
    workflowOrToolId: 'n8n-wf-reset-ad',
    context: ['tool_name' => 'ad_unlock_account', 'correlation_id' => 'hive-req-55']
);
$t->assertSame(Collector::SOURCE_HIVE, $e5->sourcePlugin, 'hive plugin');
$t->assertSame('automation', $e5->category, 'automation category');
$t->assertSame('hive-req-55', $e5->correlationId, 'correlationId extracted');
$t->assertTrue(in_array('EU-AI-Act-Art12', $e5->complianceTags, true), 'EU AI Act tag present');

// 6. glpi-realtime session revocation
$e6 = $collector->collectRealtimeEvent(
    action: 'session.revoked',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    actorId: 2,
    actorName: 'superadmin',
    actorIp: '10.0.0.5',
    entityId: 0,
    targetUserId: '42',
    context: ['reason' => 'password_reset', 'session_id' => 'ws-sess-secret']
);
$t->assertSame(Collector::SOURCE_REALTIME, $e6->sourcePlugin, 'realtime plugin');
$t->assertSame('session', $e6->category, 'session category');
$t->assertSame(AuditEvent::SEVERITY_NOTICE, $e6->severity, 'revocation is notice');
$t->assertSame(SecretScrubber::REDACTED, $e6->attributes['session_id'], 'session_id redacted');

// 7. Generic plugin events (glpi-chatbridge, glpi-runbooks)
$e7 = $collector->collectPluginEvent(
    sourcePlugin: Collector::SOURCE_CHATBRIDGE,
    category: 'messaging',
    action: 'channel.relay_blocked',
    outcome: AuditEvent::OUTCOME_BLOCKED,
    severity: AuditEvent::SEVERITY_WARNING,
    message: 'External chat relay blocked by policy',
    actorId: 9,
    actorName: 'bot-bridge',
    entityId: 1,
    targetType: 'Ticket',
    targetId: '1024',
);
$e8 = $collector->collectPluginEvent(
    sourcePlugin: Collector::SOURCE_RUNBOOKS,
    category: 'automation',
    action: 'runbook.executed',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_NOTICE,
    message: 'Runbook disk-cleanup executed on srv-01',
    actorId: 5,
    actorName: 'ops-lead',
    entityId: 1,
    targetType: 'Runbook',
    targetId: 'rb-12',
);

$t->assertSame(Collector::SOURCE_CHATBRIDGE, $e7->sourcePlugin, 'chatbridge plugin');
$t->assertSame(Collector::SOURCE_RUNBOOKS, $e8->sourcePlugin, 'runbooks plugin');
$t->assertSame(8, $queue->getPendingCount(), 'all 8 ecosystem events enqueued in BatchQueue');

$t->finish('collector_ecosystem_test');
