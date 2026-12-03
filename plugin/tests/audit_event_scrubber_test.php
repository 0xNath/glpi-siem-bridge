<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\SecretScrubber;

$t = new TestRunner();

// 1. Sensitive keys are scrubbed recursively while metadata keys survive
$input = [
    'password'        => 'SuperSecretPass!123',
    'api_key'         => 'plain-api-key-value',
    'session_id'      => 'sess_abcdef123456',
    'secret_id'       => 'sec-42',
    'token_id'        => 'tok-99',
    'secret_type'     => 'ssh_key',
    'nested'          => [
        'authorization' => 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature12345',
        'plaintext'     => 'vault-decrypted-material',
        'safe_note'     => 'Approved by security lead',
    ],
];

$scrubbed = SecretScrubber::scrubArray($input);
$t->assertSame(SecretScrubber::REDACTED, $scrubbed['password'], 'password key redacted');
$t->assertSame(SecretScrubber::REDACTED, $scrubbed['api_key'], 'api_key key redacted');
$t->assertSame(SecretScrubber::REDACTED, $scrubbed['session_id'], 'session_id key redacted');
$t->assertSame('sec-42', $scrubbed['secret_id'], 'secret_id metadata preserved');
$t->assertSame('tok-99', $scrubbed['token_id'], 'token_id metadata preserved');
$t->assertSame('ssh_key', $scrubbed['secret_type'], 'secret_type metadata preserved');
$t->assertSame(SecretScrubber::REDACTED, $scrubbed['nested']['authorization'], 'nested authorization redacted');
$t->assertSame(SecretScrubber::REDACTED, $scrubbed['nested']['plaintext'], 'nested plaintext redacted');
$t->assertSame('Approved by security lead', $scrubbed['nested']['safe_note'], 'safe note preserved');

// 2. Secret patterns embedded in benign string fields are scrubbed
$dtToken = 'dt0c01.ABCDEFGH1234.SECRETVALUE1234567890ABCDEF';
$ghToken = 'ghp_1234567890abcdefghijklmnopQRSTUV';
$jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsInJvbGUiOiJhZG1pbiJ9.AbCdEfGhIjKlMnOpQrStUvWxYz';
$awsKey = 'AKIAIOSFODNN7EXAMPLE';
$urlWithCreds = 'https://admin:hunter2@siem.internal/ingest';
$pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";

$t->assertNotContains($dtToken, SecretScrubber::scrubString("Used token {$dtToken}"), 'Dynatrace token scrubbed');
$t->assertNotContains($ghToken, SecretScrubber::scrubString("PAT {$ghToken}"), 'GitHub token scrubbed');
$t->assertNotContains($jwt, SecretScrubber::scrubString("JWT {$jwt}"), 'JWT scrubbed');
$t->assertNotContains($awsKey, SecretScrubber::scrubString("AWS {$awsKey}"), 'AWS key scrubbed');
$t->assertNotContains('hunter2', SecretScrubber::scrubString($urlWithCreds), 'URL password scrubbed');
$t->assertContains('https://[REDACTED]@siem.internal/ingest', SecretScrubber::scrubString($urlWithCreds), 'URL host preserved');
$t->assertNotContains('MIIEowIBAAKCAQEA', SecretScrubber::scrubString($pem), 'PEM body scrubbed');

// 3. AuditEvent enforces zero-secret scrubbing on message & attributes + round-trips persistence
$event = new AuditEvent(
    sourcePlugin: 'glpi-vault',
    category: 'secrets',
    action: 'secret.reveal',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_NOTICE,
    message: "Revealed secret with accidental Bearer mySuperSecretTokenValue12345",
    actorId: 7,
    actorName: 'alice',
    actorIp: '192.0.2.10',
    entityId: 0,
    targetType: 'VaultSecret',
    targetId: 'sec-100',
    correlationId: 'corr-1',
    complianceTags: ['NIS2-Art21', 'ISO27001-A.8.24'],
    attributes: [
        'secret_id' => 'sec-100',
        'decrypted_value' => 'TOP-SECRET-VALUE',
    ],
);

$t->assertNotContains('mySuperSecretTokenValue12345', $event->message, 'Bearer token scrubbed from message');
$t->assertSame(SecretScrubber::REDACTED, $event->attributes['decrypted_value'], 'decrypted_value scrubbed');
$t->assertSame('sec-100', $event->attributes['secret_id'], 'secret_id kept');
$t->assertSame(5, $event->getSyslogSeverity(), 'notice maps to RFC5424 severity 5');
$t->assertSame(3, $event->getCefSeverity(), 'notice maps to CEF severity 3');

$persisted = $event->toPersistedArray();
$restored = AuditEvent::fromPersistedArray($persisted);
$t->assertSame($event->eventId, $restored->eventId, 'eventId round-trips');
$t->assertSame($event->timestamp, $restored->timestamp, 'timestamp round-trips');
$t->assertSame($event->sourcePlugin, $restored->sourcePlugin, 'sourcePlugin round-trips');
$t->assertSame($event->complianceTags, $restored->complianceTags, 'complianceTags round-trip');

$t->finish('audit_event_scrubber_test');
