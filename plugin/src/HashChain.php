<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Tamper-evident SHA-256 audit hash chain with optional HMAC-SHA256 seal.
 *
 * Each chained entry records:
 * - seq:        1-based strictly monotonic sequence number
 * - prev_hash:  64-hex-char SHA-256 of the previous entry (GENESIS_HASH for seq 1)
 * - record:     scrubbed audit payload (unconditionally passed through SecretScrubber)
 * - entry_hash: sha256(prev_hash . canonical_json(record))
 * - chain_hmac: optional HMAC-SHA256 seal over "seq|prev_hash|entry_hash"
 */
final class HashChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    public const HASH_ALGO    = 'sha256';

    private int $headSeq;
    private string $headHash;
    private ?string $hmacKey;

    /**
     * @var list<array{
     *     seq: int,
     *     prev_hash: string,
     *     record: array<string, mixed>,
     *     entry_hash: string,
     *     chain_hmac?: string
     * }>
     */
    private array $entries = [];

    public function __construct(
        ?string $hmacKey = null,
        int $initialSeq = 0,
        string $initialHash = self::GENESIS_HASH,
    ) {
        $this->hmacKey = ($hmacKey !== null && $hmacKey !== '') ? $hmacKey : null;
        $this->headSeq = max(0, $initialSeq);
        $this->headHash = $initialHash !== '' ? $initialHash : self::GENESIS_HASH;
    }

    /**
     * Append an AuditEvent or raw associative record to the hash chain.
     *
     * Unconditionally passes the record through SecretScrubber before hashing.
     *
     * @param AuditEvent|array<string, mixed> $record
     * @return array{
     *     seq: int,
     *     prev_hash: string,
     *     record: array<string, mixed>,
     *     entry_hash: string,
     *     chain_hmac?: string
     * }
     */
    public function append(AuditEvent|array $record): array
    {
        $payload = $record instanceof AuditEvent
            ? $record->toPersistedArray()
            : $record;

        /** @var array<string, mixed> $scrubbed */
        $scrubbed = SecretScrubber::scrubArray($payload);

        $seq = $this->headSeq + 1;
        $prevHash = $this->headHash;
        $entryHash = self::computeEntryHash($prevHash, $scrubbed);

        $entry = [
            'seq'        => $seq,
            'prev_hash'  => $prevHash,
            'record'     => $scrubbed,
            'entry_hash' => $entryHash,
        ];

        if ($this->hmacKey !== null) {
            $entry['chain_hmac'] = self::computeHmac($seq, $prevHash, $entryHash, $this->hmacKey);
        }

        $this->headSeq = $seq;
        $this->headHash = $entryHash;
        $this->entries[] = $entry;

        return $entry;
    }

    /**
     * @return list<array{
     *     seq: int,
     *     prev_hash: string,
     *     record: array<string, mixed>,
     *     entry_hash: string,
     *     chain_hmac?: string
     * }>
     */
    public function getEntries(): array
    {
        return $this->entries;
    }

    public function getHeadSeq(): int
    {
        return $this->headSeq;
    }

    public function getHeadHash(): string
    {
        return $this->headHash;
    }

    /**
     * Produce deterministic canonical JSON with recursively sorted object keys.
     *
     * @param array<int|string, mixed> $data
     */
    public static function canonicalJson(array $data): string
    {
        $normalized = self::sortRecursive($data);
        return json_encode(
            $normalized,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * Compute sha256(prev_hash || canonical_json(record)).
     *
     * @param array<string, mixed> $record
     */
    public static function computeEntryHash(string $prevHash, array $record): string
    {
        return hash(self::HASH_ALGO, $prevHash . self::canonicalJson($record));
    }

    /**
     * Compute HMAC-SHA256 seal over sequence, previous hash, and entry hash.
     */
    public static function computeHmac(int $seq, string $prevHash, string $entryHash, string $hmacKey): string
    {
        return hash_hmac(self::HASH_ALGO, $seq . '|' . $prevHash . '|' . $entryHash, $hmacKey);
    }

    /**
     * Standalone deterministic verifier for a sequence of chained audit entries.
     *
     * Detects deletions, insertions, reorderings, field tampering, malformed entries,
     * and HMAC seal mismatches. Returns the exact first corrupted sequence number & reason.
     *
     * @param list<array<string, mixed>> $entries
     * @return array{
     *     valid: bool,
     *     checked_count: int,
     *     first_error_seq: ?int,
     *     first_error_index: ?int,
     *     reason: ?string,
     *     details: ?string,
     *     head_seq: int,
     *     head_hash: string,
     *     hmac_verified: bool
     * }
     */
    public static function verifyChain(
        array $entries,
        ?string $hmacKey = null,
        int $expectedStartSeq = 1,
        string $expectedGenesisHash = self::GENESIS_HASH,
    ): array {
        $verifyHmac = ($hmacKey !== null && $hmacKey !== '');
        $expectedSeq = max(1, $expectedStartSeq);
        $expectedPrevHash = $expectedGenesisHash;
        $checked = 0;
        $lastValidSeq = $expectedSeq - 1;
        $lastValidHash = $expectedGenesisHash;

        foreach (array_values($entries) as $index => $entry) {
            if (!is_array($entry)) {
                return self::failureResult(
                    $checked,
                    $expectedSeq,
                    $index,
                    'malformed_entry',
                    sprintf('Entry at index %d is not an array', $index),
                    $lastValidSeq,
                    $lastValidHash,
                    false
                );
            }

            $seq = $entry['seq'] ?? null;
            $prevHash = $entry['prev_hash'] ?? null;
            $record = $entry['record'] ?? null;
            $entryHash = $entry['entry_hash'] ?? null;

            if (!is_int($seq) || !is_string($prevHash) || !is_array($record) || !is_string($entryHash)) {
                return self::failureResult(
                    $checked,
                    is_int($seq) ? $seq : $expectedSeq,
                    $index,
                    'malformed_entry',
                    sprintf('Entry at index %d is missing required chain fields (seq, prev_hash, record, entry_hash)', $index),
                    $lastValidSeq,
                    $lastValidHash,
                    false
                );
            }

            if ($seq !== $expectedSeq) {
                $reason = $seq > $expectedSeq ? 'sequence_gap_or_deletion' : 'sequence_reorder_or_duplicate';
                return self::failureResult(
                    $checked,
                    $seq,
                    $index,
                    $reason,
                    sprintf('Expected seq %d at index %d, found seq %d', $expectedSeq, $index, $seq),
                    $lastValidSeq,
                    $lastValidHash,
                    false
                );
            }

            if (!hash_equals($expectedPrevHash, $prevHash)) {
                return self::failureResult(
                    $checked,
                    $seq,
                    $index,
                    'prev_hash_mismatch',
                    sprintf('Entry seq %d prev_hash does not match previous entry_hash', $seq),
                    $lastValidSeq,
                    $lastValidHash,
                    false
                );
            }

            $recomputedHash = self::computeEntryHash($prevHash, $record);
            if (!hash_equals($recomputedHash, $entryHash)) {
                return self::failureResult(
                    $checked,
                    $seq,
                    $index,
                    'entry_hash_mismatch',
                    sprintf('Entry seq %d payload was tampered (entry_hash mismatch)', $seq),
                    $lastValidSeq,
                    $lastValidHash,
                    false
                );
            }

            if ($verifyHmac) {
                $chainHmac = $entry['chain_hmac'] ?? null;
                if (!is_string($chainHmac) || $chainHmac === '') {
                    return self::failureResult(
                        $checked,
                        $seq,
                        $index,
                        'hmac_missing',
                        sprintf('Entry seq %d is missing required chain_hmac seal', $seq),
                        $lastValidSeq,
                        $lastValidHash,
                        false
                    );
                }

                $expectedHmac = self::computeHmac($seq, $prevHash, $entryHash, $hmacKey);
                if (!hash_equals($expectedHmac, $chainHmac)) {
                    return self::failureResult(
                        $checked,
                        $seq,
                        $index,
                        'hmac_mismatch',
                        sprintf('Entry seq %d chain_hmac verification failed (wrong key or forged seal)', $seq),
                        $lastValidSeq,
                        $lastValidHash,
                        false
                    );
                }
            }

            $checked++;
            $lastValidSeq = $seq;
            $lastValidHash = $entryHash;
            $expectedSeq++;
            $expectedPrevHash = $entryHash;
        }

        return [
            'valid'             => true,
            'checked_count'     => $checked,
            'first_error_seq'   => null,
            'first_error_index' => null,
            'reason'            => null,
            'details'           => null,
            'head_seq'          => $lastValidSeq,
            'head_hash'         => $lastValidHash,
            'hmac_verified'     => $verifyHmac,
        ];
    }

    /**
     * @return array{
     *     valid: bool,
     *     checked_count: int,
     *     first_error_seq: ?int,
     *     first_error_index: ?int,
     *     reason: ?string,
     *     details: ?string,
     *     head_seq: int,
     *     head_hash: string,
     *     hmac_verified: bool
     * }
     */
    private static function failureResult(
        int $checked,
        int $errorSeq,
        int $errorIndex,
        string $reason,
        string $details,
        int $headSeq,
        string $headHash,
        bool $hmacVerified,
    ): array {
        return [
            'valid'             => false,
            'checked_count'     => $checked,
            'first_error_seq'   => $errorSeq,
            'first_error_index' => $errorIndex,
            'reason'            => $reason,
            'details'           => $details,
            'head_seq'          => $headSeq,
            'head_hash'         => $headHash,
            'hmac_verified'     => $hmacVerified,
        ];
    }

    /**
     * Recursively sort associative arrays by key while preserving sequential list order.
     *
     * @param array<int|string, mixed> $data
     * @return array<int|string, mixed>
     */
    private static function sortRecursive(array $data): array
    {
        if (array_is_list($data)) {
            $list = [];
            foreach ($data as $item) {
                $list[] = is_array($item) ? self::sortRecursive($item) : $item;
            }
            return $list;
        }

        ksort($data, SORT_STRING);
        $sorted = [];
        foreach ($data as $k => $v) {
            $sorted[$k] = is_array($v) ? self::sortRecursive($v) : $v;
        }

        return $sorted;
    }
}
