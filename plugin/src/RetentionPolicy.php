<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Retention & Immutable Legal Hold Policy Engine.
 *
 * Enforces per-category retention windows (e.g. security/NIS2 = 365 days,
 * operational = 90 days) and immutable Legal Hold flags that prevent premature
 * purge of records tied to active security incidents or investigations.
 */
final class RetentionPolicy
{
    public const DEFAULT_SECURITY_DAYS    = 365;
    public const DEFAULT_OPERATIONAL_DAYS = 90;

    /**
     * Default retention windows (in days) per category.
     *
     * @var array<string, int>
     */
    private array $categoryRetentionDays;

    private int $defaultDays;

    /**
     * Active legal holds keyed by hold_id.
     *
     * @var array<string, array{
     *     hold_id: string,
     *     scope_type: string,
     *     scope_value: string,
     *     reason: string,
     *     placed_by: string,
     *     placed_at: int,
     *     immutable: bool,
     *     released: bool,
     *     released_by: ?string,
     *     released_at: ?int,
     *     release_reason: ?string
     * }>
     */
    private array $legalHolds = [];

    /** @var callable(): int */
    private $clock;

    /**
     * @param array<string, int> $categoryOverrides Per-category retention windows in days
     * @param callable(): int|null $clock Optional epoch clock for deterministic testing
     */
    public function __construct(
        int $securityDays = self::DEFAULT_SECURITY_DAYS,
        int $operationalDays = self::DEFAULT_OPERATIONAL_DAYS,
        array $categoryOverrides = [],
        ?callable $clock = null,
    ) {
        $secDays = max(1, $securityDays);
        $opDays = max(1, $operationalDays);
        $this->defaultDays = $opDays;
        $this->clock = $clock ?? static fn (): int => time();

        $this->categoryRetentionDays = [
            // Security / NIS2 categories (default 365d)
            'auth'                  => $secDays,
            'authentication'        => $secDays,
            'session'               => $secDays,
            'privilege_change'      => $secDays,
            'iam'                   => $secDays,
            'secret_access'         => $secDays,
            'secrets'               => $secDays,
            'dlp'                   => $secDays,
            'change_waiver'         => $secDays,
            'onboarding_revocation' => $secDays,
            'ai_tool_call'          => $secDays,
            'automation'            => $secDays,
            'config_change'         => $secDays,
            'cmdb_shadow_it'        => $secDays,
            // Operational categories (default 90d)
            'operational'           => $opDays,
            'messaging'             => $opDays,
            'audit'                 => $opDays,
            'health'                => $opDays,
        ];

        foreach ($categoryOverrides as $category => $days) {
            $normalized = strtolower(trim($category));
            if ($normalized !== '' && $days >= 1) {
                $this->categoryRetentionDays[$normalized] = $days;
            }
        }
    }

    /**
     * Get configured retention window (in days) for a given category.
     */
    public function getRetentionDays(string $category): int
    {
        $normalized = strtolower(trim($category));
        return $this->categoryRetentionDays[$normalized] ?? $this->defaultDays;
    }

    /**
     * Place a legal hold protecting matching records from purge.
     *
     * @param string $scopeType One of 'event_id', 'correlation_id', 'category', 'source_plugin'
     * @param bool $immutable When true, the hold cannot be released via releaseLegalHold()
     */
    public function placeLegalHold(
        string $holdId,
        string $scopeType,
        string $scopeValue,
        string $reason,
        string $placedBy,
        bool $immutable = true,
    ): bool {
        $holdId = trim($holdId);
        $scopeValue = trim($scopeValue);
        if ($holdId === '' || $scopeValue === '') {
            return false;
        }

        if (!in_array($scopeType, ['event_id', 'correlation_id', 'category', 'source_plugin'], true)) {
            return false;
        }

        // Never allow silently overwriting an existing immutable legal hold
        if (isset($this->legalHolds[$holdId]) && $this->legalHolds[$holdId]['immutable'] && !$this->legalHolds[$holdId]['released']) {
            return false;
        }

        $this->legalHolds[$holdId] = [
            'hold_id'        => $holdId,
            'scope_type'     => $scopeType,
            'scope_value'    => $scopeValue,
            'reason'         => SecretScrubber::scrubString($reason),
            'placed_by'      => SecretScrubber::scrubString($placedBy),
            'placed_at'      => ($this->clock)(),
            'immutable'      => $immutable,
            'released'       => false,
            'released_by'    => null,
            'released_at'    => null,
            'release_reason' => null,
        ];

        return true;
    }

    /**
     * Attempt to release a non-immutable legal hold. Immutable holds always reject release.
     */
    public function releaseLegalHold(string $holdId, string $releasedBy, string $reason): bool
    {
        if (!isset($this->legalHolds[$holdId])) {
            return false;
        }

        if ($this->legalHolds[$holdId]['immutable']) {
            return false;
        }

        $this->legalHolds[$holdId]['released'] = true;
        $this->legalHolds[$holdId]['released_by'] = SecretScrubber::scrubString($releasedBy);
        $this->legalHolds[$holdId]['released_at'] = ($this->clock)();
        $this->legalHolds[$holdId]['release_reason'] = SecretScrubber::scrubString($reason);

        return true;
    }

    /**
     * Return all active (unreleased) legal holds.
     *
     * @return list<array<string, mixed>>
     */
    public function getActiveLegalHolds(): array
    {
        $active = [];
        foreach ($this->legalHolds as $hold) {
            if (!$hold['released']) {
                $active[] = $hold;
            }
        }
        return $active;
    }

    /**
     * Check whether a record is protected by an inline legal_hold flag or an active legal hold rule.
     *
     * @param AuditEvent|array<string, mixed> $record
     */
    public function isUnderLegalHold(AuditEvent|array $record): bool
    {
        $data = self::extractRecordMetadata($record);

        if ($data['legal_hold'] === true) {
            return true;
        }

        foreach ($this->legalHolds as $hold) {
            if ($hold['released']) {
                continue;
            }
            $matches = match ($hold['scope_type']) {
                'event_id'       => $data['event_id'] !== null && $data['event_id'] === $hold['scope_value'],
                'correlation_id' => $data['correlation_id'] !== null && $data['correlation_id'] === $hold['scope_value'],
                'category'       => strtolower($data['category']) === strtolower($hold['scope_value']),
                'source_plugin'  => strtolower($data['source_plugin']) === strtolower($hold['scope_value']),
                default          => false,
            };
            if ($matches) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether a record has exceeded its category retention window.
     *
     * @param AuditEvent|array<string, mixed> $record
     */
    public function isExpired(AuditEvent|array $record, ?int $nowTimestamp = null): bool
    {
        $now = $nowTimestamp ?? ($this->clock)();
        $data = self::extractRecordMetadata($record);
        if ($data['timestamp_epoch'] === null) {
            return false;
        }

        $retentionSeconds = $this->getRetentionDays($data['category']) * 86400;
        return ($now - $data['timestamp_epoch']) >= $retentionSeconds;
    }

    /**
     * Determine whether a record is eligible for purge (expired AND not under Legal Hold).
     *
     * @param AuditEvent|array<string, mixed> $record
     */
    public function canPurge(AuditEvent|array $record, ?int $nowTimestamp = null): bool
    {
        if ($this->isUnderLegalHold($record)) {
            return false;
        }

        return $this->isExpired($record, $nowTimestamp);
    }

    /**
     * Partition a list of records into purgeable, retained (within window), and held (expired but protected by legal hold).
     *
     * @param list<AuditEvent|array<string, mixed>> $records
     * @return array{
     *     purgeable: list<AuditEvent|array<string, mixed>>,
     *     retained: list<AuditEvent|array<string, mixed>>,
     *     held: list<AuditEvent|array<string, mixed>>
     * }
     */
    public function evaluateBatch(array $records, ?int $nowTimestamp = null): array
    {
        $now = $nowTimestamp ?? ($this->clock)();
        $purgeable = [];
        $retained = [];
        $held = [];

        foreach ($records as $record) {
            $underHold = $this->isUnderLegalHold($record);
            $expired = $this->isExpired($record, $now);

            if ($underHold) {
                $held[] = $record;
            } elseif ($expired) {
                $purgeable[] = $record;
            } else {
                $retained[] = $record;
            }
        }

        return [
            'purgeable' => $purgeable,
            'retained'  => $retained,
            'held'      => $held,
        ];
    }

    /**
     * @param AuditEvent|array<string, mixed> $record
     * @return array{
     *     event_id: ?string,
     *     correlation_id: ?string,
     *     category: string,
     *     source_plugin: string,
     *     timestamp_epoch: ?int,
     *     legal_hold: bool
     * }
     */
    private static function extractRecordMetadata(AuditEvent|array $record): array
    {
        if ($record instanceof AuditEvent) {
            $ts = strtotime($record->timestamp);
            return [
                'event_id'        => $record->eventId,
                'correlation_id'  => $record->correlationId,
                'category'        => $record->category,
                'source_plugin'   => $record->sourcePlugin,
                'timestamp_epoch' => $ts !== false ? $ts : null,
                'legal_hold'      => (bool) ($record->attributes['legal_hold'] ?? false),
            ];
        }

        // Support both raw persisted record arrays and HashChain entries wrapping ['record' => ...]
        $inner = (isset($record['record']) && is_array($record['record'])) ? $record['record'] : $record;
        $tsRaw = $inner['timestamp'] ?? ($inner['@timestamp'] ?? null);
        $ts = is_string($tsRaw) ? strtotime($tsRaw) : (is_int($tsRaw) ? $tsRaw : false);

        $attributes = is_array($inner['attributes'] ?? null) ? $inner['attributes'] : [];
        $inlineHold = (bool) ($record['legal_hold'] ?? ($inner['legal_hold'] ?? ($attributes['legal_hold'] ?? false)));

        return [
            'event_id'        => is_string($inner['event_id'] ?? null) ? $inner['event_id'] : null,
            'correlation_id'  => is_string($inner['correlation_id'] ?? null) ? $inner['correlation_id'] : null,
            'category'        => is_string($inner['category'] ?? null) ? $inner['category'] : 'operational',
            'source_plugin'   => is_string($inner['source_plugin'] ?? null) ? $inner['source_plugin'] : 'glpi-core',
            'timestamp_epoch' => $ts !== false ? $ts : null,
            'legal_hold'      => $inlineHold,
        ];
    }
}
