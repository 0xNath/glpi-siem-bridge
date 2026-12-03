<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\Formatter\CefFormatter;
use GlpiPlugin\SiemBridge\Formatter\JsonFormatter;
use GlpiPlugin\SiemBridge\Formatter\SyslogRfc5424Formatter;

$t = new TestRunner();

$event = new AuditEvent(
    sourcePlugin: 'glpi-documentaliste',
    category: 'dlp',
    action: 'dlp.block',
    outcome: AuditEvent::OUTCOME_BLOCKED,
    severity: AuditEvent::SEVERITY_WARNING,
    message: "Blocked pipe|value, eq=sign, backslash\\here, quote\"and]bracket\nline2",
    actorId: 15,
    actorName: 'jdoe',
    actorIp: '203.0.113.44',
    entityId: 2,
    targetType: 'Document',
    targetId: 'doc=99',
    correlationId: 'corr-xyz',
    complianceTags: ['GDPR-Art32', 'NIS2-Art21'],
    attributes: ['rule' => 'secret_detector', 'api_key' => 'should-not-leak'],
    eventId: '11111111-2222-4333-8444-555555555555',
    timestamp: '2026-12-03T23:55:00.123Z',
);

// 1. JsonFormatter (array & NDJSON)
$jsonArrayFmt = new JsonFormatter(hostname: 'glpi-prod-01', environment: 'prod', jsonArrayBatch: true);
$decodedSingle = json_decode($jsonArrayFmt->format($event), true, 512, JSON_THROW_ON_ERROR);
$t->assertSame('2026-12-03T23:55:00.123Z', $decodedSingle['@timestamp'], 'JSON @timestamp');
$t->assertSame('glpi-prod-01', $decodedSingle['observer']['hostname'], 'JSON observer.hostname');
$t->assertSame('glpi.glpi-documentaliste', $decodedSingle['event']['dataset'], 'JSON event.dataset');
$t->assertSame('[REDACTED]', $decodedSingle['attributes']['api_key'], 'JSON zero-secret invariant');

$decodedBatch = json_decode($jsonArrayFmt->formatBatch([$event, $event]), true, 512, JSON_THROW_ON_ERROR);
$t->assertSame(2, count($decodedBatch), 'JSON array batch has 2 records');

$ndjsonFmt = new JsonFormatter(hostname: 'glpi-prod-01', environment: 'prod', jsonArrayBatch: false);
$ndjsonLines = explode("\n", $ndjsonFmt->formatBatch([$event, $event]));
$t->assertSame(2, count($ndjsonLines), 'NDJSON batch has 2 lines');

// 2. CefFormatter escaping
$cefFmt = new CefFormatter('0.1.0');
$cefLine = $cefFmt->format($event);
$t->assertTrue(str_starts_with($cefLine, 'CEF:0|0xNath|glpi-siem-bridge|0.1.0|glpi-documentaliste:dlp.block|'), 'CEF header prefix');
$t->assertContains('externalId=11111111-2222-4333-8444-555555555555', $cefLine, 'CEF externalId');
$t->assertContains('eq\\=sign', $cefLine, 'CEF extension equals escaped');
$t->assertContains('backslash\\\\here', $cefLine, 'CEF extension backslash escaped');
$t->assertContains('\\nline2', $cefLine, 'CEF extension newline escaped');
$t->assertContains('cs3=doc\\=99', $cefLine, 'CEF targetId equals escaped');
$t->assertNotContains("\n", $cefLine, 'CEF single line has no raw LF');
$t->assertSame('a\\|b\\\\c d', CefFormatter::escapeHeader("a|b\\c\nd"), 'CEF header escape helper');

// 3. SyslogRfc5424Formatter escaping & PRI
$syslogFmt = new SyslogRfc5424Formatter(facility: 10, hostname: 'glpi-prod-01', appName: 'glpi-siem-bridge');
$syslogLine = $syslogFmt->format($event);
// facility=10 (authpriv), severity=warning(4) => PRI = 10*8 + 4 = 84
$t->assertTrue(str_starts_with($syslogLine, '<84>1 2026-12-03T23:55:00.123Z glpi-prod-01 glpi-siem-bridge '), 'RFC5424 PRI/version/timestamp/host/app');
$t->assertContains('[glpi@32473 ', $syslogLine, 'RFC5424 structured data block');
$t->assertContains('plugin="glpi-documentaliste"', $syslogLine, 'RFC5424 plugin SD-PARAM');
$t->assertNotContains("\n", $syslogLine, 'RFC5424 single line has no raw LF');
$t->assertSame('a\\\\b\\"c\\]d e', SyslogRfc5424Formatter::escapeSdParamValue("a\\b\"c]d\ne"), 'RFC5424 SD-PARAM escape helper');

$t->finish('formatters_test');
