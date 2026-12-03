<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Formatter;

use GlpiPlugin\SiemBridge\AuditEvent;

/**
 * ArcSight Common Event Format (CEF:0) formatter.
 *
 * Follows Micro Focus / OpenText ArcSight CEF rev 25 escaping rules:
 * - Header fields: backslash (\) -> \\, pipe (|) -> \|, CR/LF stripped.
 * - Extension values: backslash (\) -> \\, equals (=) -> \=, LF -> \n, CR -> \r.
 */
final class CefFormatter implements FormatterInterface
{
    private const VENDOR = '0xNath';
    private const PRODUCT = 'glpi-siem-bridge';

    public function __construct(
        private readonly string $deviceVersion = '0.1.0',
    ) {
    }

    public function getName(): string
    {
        return 'cef';
    }

    public function getContentType(): string
    {
        return 'text/plain; charset=utf-8';
    }

    public function format(AuditEvent $event): string
    {
        $signatureId = $event->sourcePlugin . ':' . $event->action;
        $name = sprintf('%s %s (%s)', $event->sourcePlugin, $event->action, $event->outcome);
        $severity = $event->getCefSeverity();

        $header = implode('|', [
            'CEF:0',
            self::escapeHeader(self::VENDOR),
            self::escapeHeader(self::PRODUCT),
            self::escapeHeader($this->deviceVersion),
            self::escapeHeader($signatureId),
            self::escapeHeader($name),
            (string) $severity,
        ]);

        $extensions = $this->buildExtensions($event);

        return $header . '|' . $extensions;
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function formatBatch(array $events): string
    {
        $lines = array_map(fn (AuditEvent $event): string => $this->format($event), $events);
        return implode("\n", $lines);
    }

    private function buildExtensions(AuditEvent $event): string
    {
        $pairs = [
            'externalId' => $event->eventId,
            'rt'         => $event->timestamp,
            'cat'        => $event->category,
            'act'        => $event->action,
            'outcome'    => $event->outcome,
            'msg'        => $event->message,
            'cs1Label'   => 'sourcePlugin',
            'cs1'        => $event->sourcePlugin,
        ];

        if ($event->actorName !== null && $event->actorName !== '') {
            $pairs['suser'] = $event->actorName;
        }
        if ($event->actorId !== null) {
            $pairs['suid'] = (string) $event->actorId;
        }
        if ($event->actorIp !== null && $event->actorIp !== '') {
            $pairs['src'] = $event->actorIp;
        }
        if ($event->targetType !== null && $event->targetType !== '') {
            $pairs['cs2Label'] = 'targetType';
            $pairs['cs2'] = $event->targetType;
        }
        if ($event->targetId !== null && $event->targetId !== '') {
            $pairs['cs3Label'] = 'targetId';
            $pairs['cs3'] = $event->targetId;
        }
        if ($event->entityId !== null) {
            $pairs['cn1Label'] = 'entityId';
            $pairs['cn1'] = (string) $event->entityId;
        }
        if ($event->complianceTags !== []) {
            $pairs['cs4Label'] = 'compliance';
            $pairs['cs4'] = implode(',', $event->complianceTags);
        }
        if ($event->correlationId !== null && $event->correlationId !== '') {
            $pairs['cs5Label'] = 'correlationId';
            $pairs['cs5'] = $event->correlationId;
        }

        $chunks = [];
        foreach ($pairs as $key => $value) {
            $chunks[] = $key . '=' . self::escapeExtensionValue($value);
        }

        return implode(' ', $chunks);
    }

    public static function escapeHeader(string $value): string
    {
        $value = str_replace(["\r", "\n"], ' ', $value);
        $value = str_replace('\\', '\\\\', $value);
        return str_replace('|', '\\|', $value);
    }

    public static function escapeExtensionValue(string $value): string
    {
        $value = str_replace('\\', '\\\\', $value);
        $value = str_replace('=', '\\=', $value);
        $value = str_replace("\r", '\\r', $value);
        return str_replace("\n", '\\n', $value);
    }
}
