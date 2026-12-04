<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Immutable, zero-secret, NIS2/ISO-27001-ready normalized security audit event.
 *
 * Every field is validated and passed through SecretScrubber upon construction.
 */
final class AuditEvent
{
    public const SCHEMA_VERSION = '1.0.0';

    public const SEVERITY_DEBUG    = 'debug';
    public const SEVERITY_INFO     = 'info';
    public const SEVERITY_NOTICE   = 'notice';
    public const SEVERITY_WARNING  = 'warning';
    public const SEVERITY_ERROR    = 'error';
    public const SEVERITY_CRITICAL = 'critical';
    public const SEVERITY_ALERT    = 'alert';

    public const OUTCOME_SUCCESS = 'success';
    public const OUTCOME_FAILURE = 'failure';
    public const OUTCOME_BLOCKED = 'blocked';
    public const OUTCOME_UNKNOWN = 'unknown';

    /** @var array<string, int> RFC 5424 syslog severity mapping (0=emerg .. 7=debug) */
    private const SYSLOG_SEVERITY_MAP = [
        self::SEVERITY_ALERT    => 1,
        self::SEVERITY_CRITICAL => 2,
        self::SEVERITY_ERROR    => 3,
        self::SEVERITY_WARNING  => 4,
        self::SEVERITY_NOTICE   => 5,
        self::SEVERITY_INFO     => 6,
        self::SEVERITY_DEBUG    => 7,
    ];

    /** @var array<string, int> ArcSight CEF severity mapping (0..10) */
    private const CEF_SEVERITY_MAP = [
        self::SEVERITY_DEBUG    => 1,
        self::SEVERITY_INFO     => 2,
        self::SEVERITY_NOTICE   => 3,
        self::SEVERITY_WARNING  => 5,
        self::SEVERITY_ERROR    => 7,
        self::SEVERITY_CRITICAL => 9,
        self::SEVERITY_ALERT    => 10,
    ];

    public readonly string $eventId;
    public readonly string $timestamp;
    public readonly string $sourcePlugin;
    public readonly string $category;
    public readonly string $action;
    public readonly string $outcome;
    public readonly string $severity;
    public readonly string $message;
    public readonly ?int $actorId;
    public readonly ?string $actorName;
    public readonly ?string $actorIp;
    public readonly ?int $entityId;
    public readonly ?string $targetType;
    public readonly ?string $targetId;
    public readonly ?string $correlationId;
    /** @var list<string> */
    public readonly array $complianceTags;
    /** @var array<string, mixed> */
    public readonly array $attributes;

    /**
     * @param list<string> $complianceTags
     * @param array<string, mixed> $attributes
     */
    public function __construct(
        string $sourcePlugin,
        string $category,
        string $action,
        string $outcome,
        string $severity,
        string $message,
        ?int $actorId = null,
        ?string $actorName = null,
        ?string $actorIp = null,
        ?int $entityId = null,
        ?string $targetType = null,
        ?string $targetId = null,
        ?string $correlationId = null,
        array $complianceTags = [],
        array $attributes = [],
        ?string $eventId = null,
        ?string $timestamp = null,
    ) {
        $this->eventId = $eventId !== null && $eventId !== '' ? $eventId : self::generateUuidV4();
        $this->timestamp = $timestamp !== null && $timestamp !== ''
            ? $timestamp
            : (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z');

        $this->sourcePlugin = self::sanitizeToken($sourcePlugin, 'glpi-core');
        $this->category = self::sanitizeToken($category, 'audit');
        $this->action = self::sanitizeToken($action, 'unknown');
        $this->outcome = in_array($outcome, [
            self::OUTCOME_SUCCESS,
            self::OUTCOME_FAILURE,
            self::OUTCOME_BLOCKED,
            self::OUTCOME_UNKNOWN,
        ], true) ? $outcome : self::OUTCOME_UNKNOWN;

        $normalizedSeverity = strtolower(trim($severity));
        $this->severity = array_key_exists($normalizedSeverity, self::SYSLOG_SEVERITY_MAP)
            ? $normalizedSeverity
            : self::SEVERITY_INFO;

        $this->message = SecretScrubber::scrubString($message);
        $this->actorId = $actorId;
        $this->actorName = $actorName !== null ? SecretScrubber::scrubString($actorName) : null;
        $this->actorIp = $actorIp !== null ? trim($actorIp) : null;
        $this->entityId = $entityId;
        $this->targetType = $targetType !== null ? self::sanitizeToken($targetType, '') : null;
        $this->targetId = $targetId !== null ? SecretScrubber::scrubString($targetId) : null;
        $this->correlationId = $correlationId !== null ? SecretScrubber::scrubString($correlationId) : null;

        $tags = [];
        foreach ($complianceTags as $tag) {
            if (is_string($tag) && trim($tag) !== '') {
                $tags[] = trim($tag);
            }
        }
        $this->complianceTags = array_values(array_unique($tags));

        /** @var array<string, mixed> $scrubbed */
        $scrubbed = SecretScrubber::scrubArray($attributes);
        $this->attributes = $scrubbed;
    }

    public function getSyslogSeverity(): int
    {
        return self::SYSLOG_SEVERITY_MAP[$this->severity] ?? 6;
    }

    public function getCefSeverity(): int
    {
        return self::CEF_SEVERITY_MAP[$this->severity] ?? 2;
    }

    /**
     * Canonical array representation for ECS / Dynatrace Grail / JSON serialization.
     *
     * @return array<string, mixed>
     */
    public function toArray(string $hostname = 'glpi', string $environment = 'production'): array
    {
        return [
            '@timestamp'   => $this->timestamp,
            'timestamp'    => $this->timestamp,
            'ecs'          => ['version' => '8.11.0'],
            'schema'       => ['version' => self::SCHEMA_VERSION],
            'event'        => [
                'id'       => $this->eventId,
                'kind'     => 'event',
                'category' => [$this->category],
                'action'   => $this->action,
                'outcome'  => $this->outcome,
                'severity' => $this->getCefSeverity(),
                'module'   => $this->sourcePlugin,
                'dataset'  => 'glpi.' . $this->sourcePlugin,
            ],
            'log'          => [
                'level' => $this->severity,
            ],
            'message'      => $this->message,
            'observer'     => [
                'vendor'   => '0xNath',
                'product'  => 'glpi-siem-bridge',
                'version'  => defined('PLUGIN_SIEMBRIDGE_VERSION') ? PLUGIN_SIEMBRIDGE_VERSION : '0.2.0',
                'hostname' => $hostname !== '' ? $hostname : 'glpi',
            ],
            'service'      => [
                'name'        => 'glpi',
                'environment' => $environment !== '' ? $environment : 'production',
            ],
            'user'         => array_filter([
                'id'   => $this->actorId !== null ? (string) $this->actorId : null,
                'name' => $this->actorName,
            ], static fn ($v): bool => $v !== null && $v !== ''),
            'source'       => array_filter([
                'ip' => $this->actorIp,
            ], static fn ($v): bool => $v !== null && $v !== ''),
            'glpi'         => array_filter([
                'plugin'         => $this->sourcePlugin,
                'entity_id'      => $this->entityId,
                'target_type'    => $this->targetType,
                'target_id'      => $this->targetId,
                'correlation_id' => $this->correlationId,
            ], static fn ($v): bool => $v !== null && $v !== ''),
            'compliance'   => [
                'frameworks' => $this->complianceTags,
            ],
            'attributes'   => $this->attributes,
        ];
    }

    /**
     * Reconstruct an AuditEvent from a persisted queue record.
     *
     * @param array<string, mixed> $data
     */
    public static function fromPersistedArray(array $data): self
    {
        return new self(
            sourcePlugin: is_string($data['source_plugin'] ?? null) ? $data['source_plugin'] : 'glpi-core',
            category: is_string($data['category'] ?? null) ? $data['category'] : 'audit',
            action: is_string($data['action'] ?? null) ? $data['action'] : 'unknown',
            outcome: is_string($data['outcome'] ?? null) ? $data['outcome'] : self::OUTCOME_UNKNOWN,
            severity: is_string($data['severity'] ?? null) ? $data['severity'] : self::SEVERITY_INFO,
            message: is_string($data['message'] ?? null) ? $data['message'] : '',
            actorId: is_int($data['actor_id'] ?? null) ? $data['actor_id'] : null,
            actorName: is_string($data['actor_name'] ?? null) ? $data['actor_name'] : null,
            actorIp: is_string($data['actor_ip'] ?? null) ? $data['actor_ip'] : null,
            entityId: is_int($data['entity_id'] ?? null) ? $data['entity_id'] : null,
            targetType: is_string($data['target_type'] ?? null) ? $data['target_type'] : null,
            targetId: is_string($data['target_id'] ?? null) ? $data['target_id'] : null,
            correlationId: is_string($data['correlation_id'] ?? null) ? $data['correlation_id'] : null,
            complianceTags: is_array($data['compliance_tags'] ?? null) ? array_values($data['compliance_tags']) : [],
            attributes: is_array($data['attributes'] ?? null) ? $data['attributes'] : [],
            eventId: is_string($data['event_id'] ?? null) ? $data['event_id'] : null,
            timestamp: is_string($data['timestamp'] ?? null) ? $data['timestamp'] : null,
        );
    }

    /**
     * Compact array representation for internal queue persistence.
     *
     * @return array<string, mixed>
     */
    public function toPersistedArray(): array
    {
        return [
            'event_id'        => $this->eventId,
            'timestamp'       => $this->timestamp,
            'source_plugin'   => $this->sourcePlugin,
            'category'        => $this->category,
            'action'          => $this->action,
            'outcome'         => $this->outcome,
            'severity'        => $this->severity,
            'message'         => $this->message,
            'actor_id'        => $this->actorId,
            'actor_name'      => $this->actorName,
            'actor_ip'        => $this->actorIp,
            'entity_id'       => $this->entityId,
            'target_type'     => $this->targetType,
            'target_id'       => $this->targetId,
            'correlation_id'  => $this->correlationId,
            'compliance_tags' => $this->complianceTags,
            'attributes'      => $this->attributes,
        ];
    }

    private static function sanitizeToken(string $raw, string $fallback): string
    {
        $clean = preg_replace('/[^a-zA-Z0-9._:-]/', '_', trim($raw));
        if (!is_string($clean) || $clean === '') {
            return $fallback;
        }
        return strtolower($clean);
    }

    private static function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
