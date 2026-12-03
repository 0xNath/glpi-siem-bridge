<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\BatchQueue;
use GlpiPlugin\SiemBridge\Config;
use GlpiPlugin\SiemBridge\CronFlush;
use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;
use GlpiPlugin\SiemBridge\Formatter\JsonFormatter;
use GlpiPlugin\SiemBridge\Sink\DynatraceGrailSink;
use GlpiPlugin\SiemBridge\Sink\FileJsonlSink;
use GlpiPlugin\SiemBridge\Sink\HttpWebhookSink;
use GlpiPlugin\SiemBridge\Sink\SinkInterface;
use GlpiPlugin\SiemBridge\Sink\SinkResult;

$t = new TestRunner();

$makeEvent = static fn (string $id): AuditEvent => new AuditEvent(
    sourcePlugin: 'glpi-vault',
    category: 'secrets',
    action: 'secret.create',
    outcome: AuditEvent::OUTCOME_SUCCESS,
    severity: AuditEvent::SEVERITY_INFO,
    message: "Created secret {$id}",
    actorId: 1,
    actorName: 'admin',
    targetType: 'VaultSecret',
    targetId: $id,
    eventId: "evt-{$id}",
    timestamp: '2026-12-03T23:56:00.000Z',
);

$jsonFmt = new JsonFormatter('glpi-test', 'test', true);

// 1. FileJsonlSink write + rotation + fail-open
$tmpDir = sys_get_temp_dir() . '/glpi-siem-bridge-test-' . bin2hex(random_bytes(4));
$logFile = $tmpDir . '/audit.jsonl';
$fileSink = new FileJsonlSink($logFile, maxFileSizeBytes: 500);

$res1 = $fileSink->sendBatch([$makeEvent('1'), $makeEvent('2')], $jsonFmt);
$t->assertTrue($res1->ok, 'FileJsonlSink first write succeeds');
$t->assertSame(2, $res1->deliveredCount, 'FileJsonlSink delivered 2');
$lines = array_values(array_filter(explode("\n", (string) file_get_contents($logFile))));
$t->assertSame(2, count($lines), 'FileJsonlSink wrote 2 JSONL lines');

// Second write triggers rotation since file > 500 bytes
$res2 = $fileSink->sendBatch([$makeEvent('3')], $jsonFmt);
$t->assertTrue($res2->ok, 'FileJsonlSink rotated write succeeds');
$t->assertTrue(is_file($logFile . '.1'), 'FileJsonlSink rotated .1 file exists');

// Empty path fails open
$badFileSink = new FileJsonlSink('');
$badFileRes = $badFileSink->sendBatch([$makeEvent('x')], $jsonFmt);
$t->assertTrue(!$badFileRes->ok && !$badFileRes->retryable, 'FileJsonlSink empty path fails open non-retryable');

// Cleanup temp files
@unlink($logFile);
@unlink($logFile . '.1');
@rmdir($tmpDir);

// 2. HttpWebhookSink HTTPS enforcement, headers, TLS flag, retryability
$captured = [];
$mockTransport = static function (string $url, array $headers, string $body, int $timeout, bool $verifyTls) use (&$captured): array {
    $captured = compact('url', 'headers', 'body', 'timeout', 'verifyTls');
    return ['status' => 202, 'body' => '{"accepted":true}'];
};

$httpRejected = new HttpWebhookSink('http://insecure.example.com/ingest', 'tok', transport: $mockTransport);
$rejRes = $httpRejected->sendBatch([$makeEvent('1')], $jsonFmt);
$t->assertTrue(!$rejRes->ok && !$rejRes->retryable, 'HttpWebhookSink rejects plain HTTP by default');

$httpsOk = new HttpWebhookSink(
    endpointUrl: 'https://siem.example.com/ingest',
    authToken: 'secret-token',
    authHeader: 'Authorization',
    authScheme: 'Splunk',
    verifyTls: true,
    timeoutSeconds: 7,
    transport: $mockTransport
);
$okRes = $httpsOk->sendBatch([$makeEvent('1')], $jsonFmt);
$t->assertTrue($okRes->ok && $okRes->statusCode === 202, 'HttpWebhookSink HTTPS 202 succeeds');
$t->assertSame('Splunk secret-token', $captured['headers']['Authorization'], 'HttpWebhookSink auth header formatted');
$t->assertSame(true, $captured['verifyTls'], 'HttpWebhookSink verifyTls=true passed to transport');

// 3. DynatraceGrailSink endpoint, Api-Token header, Grail payload
$dtCaptured = [];
$dtTransport = static function (string $url, array $headers, string $body, int $timeout, bool $verifyTls) use (&$dtCaptured): array {
    $dtCaptured = compact('url', 'headers', 'body', 'timeout', 'verifyTls');
    return ['status' => 204, 'body' => ''];
};

$dtSink = new DynatraceGrailSink(
    environmentUrl: 'https://abc12345.live.dynatrace.com',
    apiToken: 'dt0c01.PUBLIC.SECRET',
    hostname: 'glpi-01',
    environment: 'prod',
    verifyTls: true,
    transport: $dtTransport
);
$dtRes = $dtSink->sendBatch([$makeEvent('dt1')], $jsonFmt);
$t->assertTrue($dtRes->ok && $dtRes->statusCode === 204, 'DynatraceGrailSink 204 succeeds');
$t->assertSame('https://abc12345.live.dynatrace.com/api/v2/logs/ingest', $dtCaptured['url'], 'Dynatrace Grail URL appended');
$t->assertSame('Api-Token dt0c01.PUBLIC.SECRET', $dtCaptured['headers']['Authorization'], 'Dynatrace Api-Token header');
$dtPayload = json_decode($dtCaptured['body'], true, 512, JSON_THROW_ON_ERROR);
$t->assertSame('INFO', $dtPayload[0]['loglevel'], 'Dynatrace Grail loglevel');
$t->assertSame('glpi-siem-bridge', $dtPayload[0]['log.source'], 'Dynatrace Grail log.source');

// 4. BatchQueue exponential backoff, maxRetries, dead-letter cap, and throwing sink fail-open
$now = 1000;
$clock = static function () use (&$now): int {
    return $now;
};

$queue = new BatchQueue(
    batchSize: 2,
    maxRetries: 2,
    maxDeadLetter: 2,
    backoffBaseSeconds: 5,
    backoffMaxSeconds: 12,
    clock: $clock
);

$t->assertSame(5, $queue->computeBackoffSeconds(1), 'backoff attempt 1 = 5s');
$t->assertSame(10, $queue->computeBackoffSeconds(2), 'backoff attempt 2 = 10s');
$t->assertSame(12, $queue->computeBackoffSeconds(3), 'backoff attempt 3 capped at 12s');

$throwingSink = new class () implements SinkInterface {
    public function getName(): string
    {
        return 'throwing';
    }
    public function sendBatch(array $events, FormatterInterface $formatter): SinkResult
    {
        throw new \RuntimeException('simulated network crash');
    }
};

$queue->enqueue($makeEvent('a'));
$queue->enqueue($makeEvent('b'));
$queue->enqueue($makeEvent('c'));

// Attempt 1 on batch [a, b] -> retried with next_attempt_at = 1005
$r1 = $queue->flushOnce($throwingSink, $jsonFmt);
$t->assertSame(0, $r1['delivered'], 'throwing sink delivered 0');
$t->assertSame(2, $r1['retried'], '2 events scheduled for retry');
$t->assertSame(0, $r1['dead_lettered'], '0 dead-lettered after attempt 1');

// Immediate flush at t=1000 picks up only [c] (a,b are backed off until 1005)
$r2 = $queue->flushOnce($throwingSink, $jsonFmt);
$t->assertSame(1, $r2['retried'], 'event c retried');

// Immediate flush at t=1001 does nothing (all backed off)
$now = 1001;
$r3 = $queue->flushOnce($throwingSink, $jsonFmt);
$t->assertSame(0, $r3['retried'], 'no events due during backoff window');
$t->assertSame(3, $r3['deferred'], '3 events still deferred');

// Advance past backoff 1 (+5s -> 1006) => attempt 2 (still <= maxRetries=2), next backoff +10s -> 1016
$now = 1006;
$queue->flushOnce($throwingSink, $jsonFmt); // a, b attempt 2
$queue->flushOnce($throwingSink, $jsonFmt); // c attempt 2

// Advance past backoff 2 (+10s -> 1020) => attempt 3 (> maxRetries=2) -> dead-lettered!
$now = 1020;
$drain = CronFlush::drain($queue, $throwingSink, $jsonFmt, maxBatches: 5);
$t->assertSame(3, $drain['dead_lettered'], 'all 3 events dead-lettered after exceeding maxRetries');
$t->assertSame(0, $queue->getPendingCount(), 'pending queue empty');
$t->assertSame(2, $queue->getDeadLetterCount(), 'dead-letter bounded to maxDeadLetter=2');
$t->assertSame(1, $queue->getDroppedDeadLetterCount(), 'oldest dead-letter evicted when cap exceeded');

// 5. setup.php fail-open & SECURED_CONFIGS registration
require_once __DIR__ . '/../setup.php';
$PLUGIN_HOOKS = [];
plugin_init_siembridge();
$t->assertSame(true, $PLUGIN_HOOKS['csrf_compliant']['siembridge'] ?? null, 'csrf_compliant registered');
$t->assertSame(Config::SECURED_KEYS, $PLUGIN_HOOKS['secured_configs']['siembridge'] ?? null, 'secured_configs registered');
$meta = plugin_version_siembridge();
$t->assertSame('GPL-3.0-or-later', $meta['license'], 'GPL-3.0-or-later license');
$t->assertSame('11.0.0', $meta['requirements']['glpi']['min'], 'GLPI 11 min');
$t->assertSame('12.99.99', $meta['requirements']['glpi']['max'], 'GLPI 12 max');

$t->finish('batch_queue_sinks_test');
