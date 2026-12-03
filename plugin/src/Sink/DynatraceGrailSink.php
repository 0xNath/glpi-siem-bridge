<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Sink;

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;

/**
 * Dynatrace Grail Logs Ingest API v2 sink (`/api/v2/logs/ingest`).
 *
 * Requires an API token with ONLY the `logs.ingest` scope (least privilege),
 * sent via `Authorization: Api-Token <token>`.
 *
 * Enforces HTTPS and TLS verification by default, and formats batches as
 * Dynatrace Grail JSON log arrays (`timestamp`, `content`, `loglevel`,
 * `log.source`, and ECS-aligned attributes).
 */
final class DynatraceGrailSink implements SinkInterface
{
    /** @var callable|null */
    private $transport;

    /**
     * @param callable(string, array<string, string>, string, int, bool): array{status: int, body: string, error?: string}|null $transport
     */
    public function __construct(
        private readonly string $environmentUrl,
        private readonly string $apiToken,
        private readonly string $hostname = 'glpi',
        private readonly string $environment = 'production',
        private readonly bool $verifyTls = true,
        private readonly int $timeoutSeconds = 5,
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    public function getName(): string
    {
        return 'dynatrace_grail';
    }

    public function getIngestUrl(): string
    {
        $base = rtrim(trim($this->environmentUrl), '/');
        if ($base === '') {
            return '';
        }
        if (str_ends_with($base, '/api/v2/logs/ingest')) {
            return $base;
        }
        return $base . '/api/v2/logs/ingest';
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function sendBatch(array $events, FormatterInterface $formatter): SinkResult
    {
        if ($events === []) {
            return SinkResult::success(0, 204);
        }

        $url = $this->getIngestUrl();
        if ($url === '' || !str_starts_with(strtolower($url), 'https://')) {
            return SinkResult::failure('Dynatrace Grail endpoint must be a valid HTTPS URL', null, false);
        }

        if (trim($this->apiToken) === '') {
            return SinkResult::failure('Dynatrace Grail API token is missing', null, false);
        }

        try {
            $records = array_map(
                fn (AuditEvent $event): array => $this->toGrailRecord($event),
                $events
            );
            $payload = json_encode(
                $records,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        } catch (\Throwable $e) {
            return SinkResult::failure('Grail serialization error: ' . $e->getMessage(), null, false);
        }

        $webhook = new HttpWebhookSink(
            endpointUrl: $url,
            authToken: $this->apiToken,
            authHeader: 'Authorization',
            authScheme: 'Api-Token',
            verifyTls: $this->verifyTls,
            timeoutSeconds: $this->timeoutSeconds,
            extraHeaders: ['Accept' => 'application/json'],
            transport: $this->transport,
            allowInsecureHttp: false,
        );

        // Pass a lightweight passthrough formatter that returns the Grail JSON payload verbatim.
        $grailFormatter = new class ($payload) implements FormatterInterface {
            public function __construct(private readonly string $preSerialized)
            {
            }
            public function getName(): string
            {
                return 'dynatrace_grail_json';
            }
            public function getContentType(): string
            {
                return 'application/json; charset=utf-8';
            }
            public function format(AuditEvent $event): string
            {
                return $this->preSerialized;
            }
            public function formatBatch(array $events): string
            {
                return $this->preSerialized;
            }
        };

        return $webhook->sendBatch($events, $grailFormatter);
    }

    /**
     * Map an AuditEvent into a Dynatrace Grail `/api/v2/logs/ingest` record.
     *
     * @return array<string, mixed>
     */
    public function toGrailRecord(AuditEvent $event): array
    {
        $loglevel = match ($event->severity) {
            AuditEvent::SEVERITY_DEBUG    => 'DEBUG',
            AuditEvent::SEVERITY_INFO     => 'INFO',
            AuditEvent::SEVERITY_NOTICE   => 'NOTICE',
            AuditEvent::SEVERITY_WARNING  => 'WARN',
            AuditEvent::SEVERITY_ERROR    => 'ERROR',
            AuditEvent::SEVERITY_CRITICAL,
            AuditEvent::SEVERITY_ALERT    => 'SEVERE',
            default                       => 'INFO',
        };

        $record = [
            'timestamp'          => $event->timestamp,
            'content'            => $event->message,
            'loglevel'           => $loglevel,
            'log.source'         => 'glpi-siem-bridge',
            'service.name'       => 'glpi',
            'service.environment'=> $this->environment,
            'host.name'          => $this->hostname,
            'event.id'           => $event->eventId,
            'event.category'     => $event->category,
            'event.action'       => $event->action,
            'event.outcome'      => $event->outcome,
            'event.module'       => $event->sourcePlugin,
            'glpi.plugin'        => $event->sourcePlugin,
            'compliance.tags'    => $event->complianceTags,
        ];

        if ($event->actorId !== null) {
            $record['user.id'] = (string) $event->actorId;
        }
        if ($event->actorName !== null && $event->actorName !== '') {
            $record['user.name'] = $event->actorName;
        }
        if ($event->actorIp !== null && $event->actorIp !== '') {
            $record['source.ip'] = $event->actorIp;
        }
        if ($event->entityId !== null) {
            $record['glpi.entity_id'] = $event->entityId;
        }
        if ($event->targetType !== null && $event->targetType !== '') {
            $record['glpi.target_type'] = $event->targetType;
        }
        if ($event->targetId !== null && $event->targetId !== '') {
            $record['glpi.target_id'] = $event->targetId;
        }
        if ($event->correlationId !== null && $event->correlationId !== '') {
            $record['trace.correlation_id'] = $event->correlationId;
        }
        if ($event->attributes !== []) {
            $record['glpi.attributes'] = $event->attributes;
        }

        return $record;
    }
}
