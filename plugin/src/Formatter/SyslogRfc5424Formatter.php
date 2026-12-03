<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Formatter;

use GlpiPlugin\SiemBridge\AuditEvent;

/**
 * RFC 5424 Syslog formatter.
 *
 * Output format:
 *   <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
 *
 * Escapes SD-PARAM values according to RFC 5424 Section 6.3.3:
 *   '\' -> '\\', '"' -> '\"', ']' -> '\]'
 */
final class SyslogRfc5424Formatter implements FormatterInterface
{
    private const NILVALUE = '-';
    private const ENTERPRISE_ID = '32473'; // RFC 5612 documentation/private enterprise number

    private readonly int $facility;
    private readonly string $hostname;
    private readonly string $appName;

    public function __construct(
        int $facility = 10, // authpriv
        string $hostname = 'glpi',
        string $appName = 'glpi-siem-bridge',
    ) {
        $this->facility = max(0, min(23, $facility));
        $this->hostname = self::sanitizeHeaderToken($hostname, 255);
        $this->appName = self::sanitizeHeaderToken($appName, 48);
    }

    public function getName(): string
    {
        return 'syslog_rfc5424';
    }

    public function getContentType(): string
    {
        return 'text/plain; charset=utf-8';
    }

    public function format(AuditEvent $event): string
    {
        $pri = ($this->facility * 8) + $event->getSyslogSeverity();
        $procId = function_exists('getmypid') && getmypid() !== false ? (string) getmypid() : self::NILVALUE;
        $msgId = self::sanitizeHeaderToken($event->sourcePlugin . '.' . $event->action, 32);

        $sdParams = [
            'eventId'      => $event->eventId,
            'plugin'       => $event->sourcePlugin,
            'category'     => $event->category,
            'action'       => $event->action,
            'outcome'      => $event->outcome,
            'severity'     => $event->severity,
        ];

        if ($event->actorName !== null && $event->actorName !== '') {
            $sdParams['actor'] = $event->actorName;
        }
        if ($event->actorId !== null) {
            $sdParams['actorId'] = (string) $event->actorId;
        }
        if ($event->actorIp !== null && $event->actorIp !== '') {
            $sdParams['actorIp'] = $event->actorIp;
        }
        if ($event->entityId !== null) {
            $sdParams['entityId'] = (string) $event->entityId;
        }
        if ($event->targetType !== null && $event->targetType !== '') {
            $sdParams['targetType'] = $event->targetType;
        }
        if ($event->targetId !== null && $event->targetId !== '') {
            $sdParams['targetId'] = $event->targetId;
        }
        if ($event->complianceTags !== []) {
            $sdParams['compliance'] = implode(',', $event->complianceTags);
        }

        $sdChunks = [];
        foreach ($sdParams as $k => $v) {
            $sdChunks[] = sprintf('%s="%s"', $k, self::escapeSdParamValue($v));
        }

        $structuredData = sprintf('[glpi@%s %s]', self::ENTERPRISE_ID, implode(' ', $sdChunks));
        $msg = str_replace(["\r", "\n"], ' ', $event->message);

        return sprintf(
            '<%d>1 %s %s %s %s %s %s %s',
            $pri,
            $event->timestamp,
            $this->hostname,
            $this->appName,
            $procId,
            $msgId,
            $structuredData,
            $msg
        );
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function formatBatch(array $events): string
    {
        $lines = array_map(fn (AuditEvent $event): string => $this->format($event), $events);
        return implode("\n", $lines);
    }

    public static function escapeSdParamValue(string $value): string
    {
        $value = str_replace(["\r", "\n"], ' ', $value);
        $value = str_replace('\\', '\\\\', $value);
        $value = str_replace('"', '\\"', $value);
        return str_replace(']', '\\]', $value);
    }

    private static function sanitizeHeaderToken(string $raw, int $maxLength): string
    {
        // RFC 5424 PRINTUSASCII: %d33-126 (no spaces or control chars)
        $clean = preg_replace('/[^\x21-\x7E]/', '', trim($raw));
        if (!is_string($clean) || $clean === '') {
            return self::NILVALUE;
        }
        return substr($clean, 0, $maxLength);
    }
}
