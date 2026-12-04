<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * RFC 4180 CSV audit log exporter with strict CSV formula-injection neutralization
 * and unconditional SecretScrubber enforcement.
 *
 * Any cell beginning with '=', '+', '-', '@', "\t", or "\r" (including after
 * leading spaces) is prefixed with a single quote "'" so spreadsheet applications
 * (Excel, LibreOffice Calc, Google Sheets) never interpret audit payloads as formulas.
 */
final class CsvExporter
{
    /**
     * Characters that trigger formula evaluation in spreadsheet applications.
     *
     * @var list<string>
     */
    private const FORMULA_TRIGGERS = ['=', '+', '-', '@', "\t", "\r"];

    /**
     * Export columns in deterministic order.
     *
     * @var list<string>
     */
    public const HEADERS = [
        'seq',
        'timestamp',
        'event_id',
        'source_plugin',
        'category',
        'action',
        'outcome',
        'severity',
        'actor_name',
        'actor_ip',
        'target_type',
        'target_id',
        'compliance_tags',
        'legal_hold',
        'entry_hash',
        'message',
    ];

    /**
     * Neutralize a single cell against CSV formula injection and scrub any secret patterns.
     */
    public static function sanitizeCell(mixed $value): string
    {
        if ($value === null) {
            return '';
        }

        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        if (is_int($value) || is_float($value)) {
            $str = (string) $value;
        } elseif (is_array($value)) {
            $scrubbed = SecretScrubber::scrubArray($value);
            $str = implode(';', array_map(
                static fn ($v): string => is_scalar($v) ? (string) $v : '',
                $scrubbed
            ));
        } elseif (is_string($value)) {
            $str = SecretScrubber::scrubString($value);
        } else {
            $str = '';
        }

        if ($str === '') {
            return '';
        }

        // Check first character AND first non-space character (defense against " =CMD(...)")
        $firstChar = $str[0];
        $ltrimmed = ltrim($str, ' ');
        $firstNonSpace = $ltrimmed !== '' ? $ltrimmed[0] : '';

        if (
            in_array($firstChar, self::FORMULA_TRIGGERS, true)
            || ($firstNonSpace !== '' && in_array($firstNonSpace, self::FORMULA_TRIGGERS, true))
        ) {
            $str = "'" . $str;
        }

        return $str;
    }

    /**
     * Export a list of AuditEvent objects, persisted arrays, or HashChain entries to CSV.
     *
     * @param list<AuditEvent|array<string, mixed>> $records
     */
    public static function export(array $records): string
    {
        $rows = [];
        $rows[] = self::formatRow(self::HEADERS);

        foreach ($records as $item) {
            $rows[] = self::formatRow(self::extractRowValues($item));
        }

        return implode("\r\n", $rows) . "\r\n";
    }

    /**
     * @param AuditEvent|array<string, mixed> $item
     * @return list<string>
     */
    private static function extractRowValues(AuditEvent|array $item): array
    {
        if ($item instanceof AuditEvent) {
            $record = $item->toPersistedArray();
            $seq = '';
            $entryHash = '';
            $legalHold = (bool) ($record['attributes']['legal_hold'] ?? false);
        } else {
            $isChained = isset($item['record']) && is_array($item['record']);
            $record = $isChained ? $item['record'] : $item;
            $seq = isset($item['seq']) ? (string) $item['seq'] : '';
            $entryHash = is_string($item['entry_hash'] ?? null) ? $item['entry_hash'] : '';
            $attrs = is_array($record['attributes'] ?? null) ? $record['attributes'] : [];
            $legalHold = (bool) ($item['legal_hold'] ?? ($record['legal_hold'] ?? ($attrs['legal_hold'] ?? false)));
        }

        $tags = is_array($record['compliance_tags'] ?? null) ? $record['compliance_tags'] : [];

        return [
            self::sanitizeCell($seq),
            self::sanitizeCell($record['timestamp'] ?? ''),
            self::sanitizeCell($record['event_id'] ?? ''),
            self::sanitizeCell($record['source_plugin'] ?? ''),
            self::sanitizeCell($record['category'] ?? ''),
            self::sanitizeCell($record['action'] ?? ''),
            self::sanitizeCell($record['outcome'] ?? ''),
            self::sanitizeCell($record['severity'] ?? ''),
            self::sanitizeCell($record['actor_name'] ?? ''),
            self::sanitizeCell($record['actor_ip'] ?? ''),
            self::sanitizeCell($record['target_type'] ?? ''),
            self::sanitizeCell($record['target_id'] ?? ''),
            self::sanitizeCell($tags),
            self::sanitizeCell($legalHold),
            self::sanitizeCell($entryHash),
            self::sanitizeCell($record['message'] ?? ''),
        ];
    }

    /**
     * Format a list of cells as an RFC 4180 CSV line.
     *
     * @param list<string> $cells
     */
    private static function formatRow(array $cells): string
    {
        $escaped = [];
        foreach ($cells as $cell) {
            if (
                str_contains($cell, ',')
                || str_contains($cell, '"')
                || str_contains($cell, "\n")
                || str_contains($cell, "\r")
            ) {
                $escaped[] = '"' . str_replace('"', '""', $cell) . '"';
            } else {
                $escaped[] = $cell;
            }
        }
        return implode(',', $escaped);
    }
}
