<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\HashChain;
use GlpiPlugin\SiemBridge\SecretScrubber;

$t = new TestRunner();

// 1. Canonical JSON is deterministic regardless of key insertion order
$c1 = HashChain::canonicalJson(['b' => 2, 'a' => ['z' => 1, 'm' => 2], 'list' => [3, 1, 2]]);
$c2 = HashChain::canonicalJson(['list' => [3, 1, 2], 'a' => ['m' => 2, 'z' => 1], 'b' => 2]);
$t->assertSame($c1, $c2, 'canonicalJson sorts object keys recursively while preserving list order');

// 2. Empty chain verifies intact
$emptyRes = HashChain::verifyChain([]);
$t->assertTrue($emptyRes['valid'], 'empty chain is valid');
$t->assertSame(0, $emptyRes['checked_count'], 'empty chain checked_count is 0');
$t->assertSame(HashChain::GENESIS_HASH, $emptyRes['head_hash'], 'empty chain head_hash is genesis');

// 3. Build a valid 4-entry chain with HMAC seal
$hmacKey = 'test-hmac-secret-key-v020';
$chain = new HashChain($hmacKey);

$events = [
    new AuditEvent('glpi-core', 'auth', 'user.login', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_INFO, 'Login ok', 1, 'alice'),
    new AuditEvent('glpi-vault', 'secret_access', 'secret.reveal', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_NOTICE, 'Revealed secret', 2, 'bob', null, 1, 'VaultSecret', 'sec-1', null, [], ['plaintext' => 'TOP-SECRET-VALUE']),
    new AuditEvent('glpi-core', 'privilege_change', 'profile.update', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_NOTICE, 'Granted admin', 1, 'alice'),
    new AuditEvent('glpi-hive', 'ai_tool_call', 'hitl.approved', AuditEvent::OUTCOME_SUCCESS, AuditEvent::SEVERITY_NOTICE, 'Approved tool', 3, 'carol'),
];

foreach ($events as $ev) {
    $chain->append($ev);
}

$entries = $chain->getEntries();
$t->assertSame(4, count($entries), '4 entries chained');
$t->assertSame(1, $entries[0]['seq'], 'first seq is 1');
$t->assertSame(HashChain::GENESIS_HASH, $entries[0]['prev_hash'], 'first prev_hash is genesis');
$t->assertSame($entries[0]['entry_hash'], $entries[1]['prev_hash'], 'entry 2 links to entry 1 hash');
$t->assertSame(SecretScrubber::REDACTED, $entries[1]['record']['attributes']['plaintext'], 'SecretScrubber enforced before hashing');

// Valid chain verification (with and without HMAC)
$okNoHmac = HashChain::verifyChain($entries);
$t->assertTrue($okNoHmac['valid'], 'valid chain passes without HMAC key');
$t->assertSame(4, $okNoHmac['checked_count'], 'all 4 entries checked');
$t->assertSame(null, $okNoHmac['first_error_seq'], 'no error seq');

$okHmac = HashChain::verifyChain($entries, $hmacKey);
$t->assertTrue($okHmac['valid'], 'valid chain passes with matching HMAC key');
$t->assertTrue($okHmac['hmac_verified'], 'hmac_verified is true');

// 4. Tampered payload detection
$tampered = $entries;
$tampered[2]['record']['message'] = 'TAMPERED MESSAGE';
$resTampered = HashChain::verifyChain($tampered, $hmacKey);
$t->assertTrue(!$resTampered['valid'], 'tampered payload fails verification');
$t->assertSame(3, $resTampered['first_error_seq'], 'tampered payload reports exact seq 3');
$t->assertSame('entry_hash_mismatch', $resTampered['reason'], 'tampered payload reason is entry_hash_mismatch');

// 5. Deleted middle entry detection
$deleted = [$entries[0], $entries[2], $entries[3]];
$resDeleted = HashChain::verifyChain($deleted, $hmacKey);
$t->assertTrue(!$resDeleted['valid'], 'deleted middle entry fails verification');
$t->assertSame(3, $resDeleted['first_error_seq'], 'deleted middle entry reports first corrupted seq 3');
$t->assertSame('sequence_gap_or_deletion', $resDeleted['reason'], 'deleted middle entry reason is sequence_gap_or_deletion');

// 6. Swapped order detection
$swapped = [$entries[0], $entries[2], $entries[1], $entries[3]];
$resSwapped = HashChain::verifyChain($swapped, $hmacKey);
$t->assertTrue(!$resSwapped['valid'], 'swapped order fails verification');
$t->assertSame(3, $resSwapped['first_error_seq'], 'swapped order reports seq 3 at index 1');
$t->assertSame('sequence_gap_or_deletion', $resSwapped['reason'], 'swapped order detected');

// 7. Re-numbered forged insertion (prev_hash mismatch)
$forged = $entries;
$forged[1]['prev_hash'] = str_repeat('a', 64);
$resPrev = HashChain::verifyChain($forged, $hmacKey);
$t->assertTrue(!$resPrev['valid'], 'prev_hash break fails verification');
$t->assertSame(2, $resPrev['first_error_seq'], 'prev_hash break reports seq 2');
$t->assertSame('prev_hash_mismatch', $resPrev['reason'], 'prev_hash break reason is prev_hash_mismatch');

// 8. HMAC key mismatch detection
$resWrongKey = HashChain::verifyChain($entries, 'wrong-hmac-key');
$t->assertTrue(!$resWrongKey['valid'], 'wrong HMAC key fails verification');
$t->assertSame(1, $resWrongKey['first_error_seq'], 'wrong HMAC key fails at seq 1');
$t->assertSame('hmac_mismatch', $resWrongKey['reason'], 'wrong HMAC key reason is hmac_mismatch');

// 9. Missing HMAC when key is required
$unsealedChain = new HashChain(null);
$unsealedChain->append($events[0]);
$resMissingHmac = HashChain::verifyChain($unsealedChain->getEntries(), $hmacKey);
$t->assertTrue(!$resMissingHmac['valid'], 'unsealed chain fails when HMAC key is required');
$t->assertSame('hmac_missing', $resMissingHmac['reason'], 'missing HMAC reason is hmac_missing');

// 10. Raw array with secret material is scrubbed before hashing
$rawChain = new HashChain();
$rawEntry = $rawChain->append([
    'category' => 'auth',
    'password' => 'hunter2',
    'message'  => 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
]);
$t->assertSame(SecretScrubber::REDACTED, $rawEntry['record']['password'], 'raw array password scrubbed');
$t->assertNotContains('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', (string) $rawEntry['record']['message'], 'raw array JWT scrubbed');

$t->finish('hash_chain_test');
