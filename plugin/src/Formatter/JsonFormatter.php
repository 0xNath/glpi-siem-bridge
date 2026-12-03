<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Formatter;

use GlpiPlugin\SiemBridge\AuditEvent;

/**
 * Structured JSON formatter compatible with Elastic Common Schema (ECS 8.x),
 * Dynatrace Grail, Wazuh JSON decoder, Splunk HEC, and Microsoft Sentinel.
 */
final class JsonFormatter implements FormatterInterface
{
    public function __construct(
        private readonly string $hostname = 'glpi',
        private readonly string $environment = 'production',
        private readonly bool $jsonArrayBatch = true,
    ) {
    }

    public function getName(): string
    {
        return 'json';
    }

    public function getContentType(): string
    {
        return $this->jsonArrayBatch
            ? 'application/json; charset=utf-8'
            : 'application/x-ndjson; charset=utf-8';
    }

    public function format(AuditEvent $event): string
    {
        return json_encode(
            $event->toArray($this->hostname, $this->environment),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function formatBatch(array $events): string
    {
        if ($this->jsonArrayBatch) {
            $payload = array_map(
                fn (AuditEvent $event): array => $event->toArray($this->hostname, $this->environment),
                $events
            );

            return json_encode(
                $payload,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        }

        $lines = array_map(fn (AuditEvent $event): string => $this->format($event), $events);
        return implode("\n", $lines);
    }
}
