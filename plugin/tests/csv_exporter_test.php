<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\CsvExporter;
use GlpiPlugin\SiemBridge\HashChain;

$t = new TestRunner();

// 1. Formula injection triggers (=, +, -, @, \t, \r) and leading-space variants
$dangerous = [
    '=CMD("calc")'          => "'=CMD(\"calc\")",
    '+1+1'                  => "'+1+1",
    '-2+3'                  => "'-2+3",
    '@SUM(A1:A2)'           => "'@SUM(A1:A2)",
    "\t=1+1"                => "'\t=1+1",
    "\r=HYPERLINK(\"http\")"=> "'\r=HYPERLINK(\"http\")",
    '  =1+1'                => "'  =1+1",
];

foreach ($dangerous as $input => $expected) {
    $t->assertSame($expected, CsvExporter::sanitizeCell($input), 'neutralized formula payload: ' . json_encode($input));
}

// 2. Benign strings are untouched
$t->assertSame('Normal audit message', CsvExporter::sanitizeCell('Normal audit message'), 'benign string unchanged');
$t->assertSame('glpi-vault', CsvExporter::sanitizeCell('glpi-vault'), 'plugin name unchanged');
$t->assertSame('', CsvExporter::sanitizeCell(null), 'null becomes empty string');

// 3. SecretScrubber is unconditionally applied during CSV sanitization
$secretCell = CsvExporter::sanitizeCell('Token ghp_abcdefghijklmnopqrstuvwxyz123456 leaked');
$t->assertNotContains('ghp_abcdefghijklmnopqrstuvwxyz123456', $secretCell, 'GitHub token scrubbed in CSV cell');
$t->assertContains('[REDACTED]', $secretCell, 'REDACTED marker present in CSV cell');

// 4. Full CSV export with chained entry and formula payload
$chain = new HashChain();
$ev = new AuditEvent(
    sourcePlugin: 'glpi-core',
    category: 'auth',
    action: 'user.login',
    outcome: AuditEvent::OUTCOME_FAILURE,
    severity: AuditEvent::SEVERITY_WARNING,
    message: '=HYPERLINK("https://evil.example","Click"), "quoted"',
    actorId: null,
    actorName: '@evil_actor',
    actorIp: '203.0.113.5',
    complianceTags: ['NIS2-Art21.2(j)', 'SOC2-CC6.1'],
);
$chain->append($ev);

$csv = CsvExporter::export($chain->getEntries());
$t->assertContains('seq,timestamp,event_id,source_plugin,category,action,outcome,severity,actor_name', $csv, 'CSV header present');
$t->assertContains("'@evil_actor", $csv, 'actor_name starting with @ neutralized');
$t->assertContains("\"'=HYPERLINK(\"\"https://evil.example\"\",\"\"Click\"\"), \"\"quoted\"\"\"", $csv, 'formula message neutralized and RFC 4180 quoted');
$t->assertContains('NIS2-Art21.2(j);SOC2-CC6.1', $csv, 'compliance tags serialized');

$t->finish('csv_exporter_test');
