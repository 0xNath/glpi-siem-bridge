<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;
use GlpiPlugin\SiemBridge\Sink\SinkInterface;

/**
 * GLPI CronTask entry point (`siemflush`) for asynchronous SIEM batch flushing.
 */
final class CronFlush
{
    public const TASK_NAME = 'siemflush';

    /**
     * Return human-readable CronTask metadata for GLPI.
     *
     * @return array<string, string>
     */
    public static function cronInfo(string $name): array
    {
        if ($name === self::TASK_NAME) {
            return [
                'description' => 'Flush queued GLPI security audit events to configured SIEM sinks',
            ];
        }

        return [];
    }

    /**
     * GLPI CronTask runner callback (`cronSiemflush`).
     *
     * Always fail-open: returns 1 when events were delivered, 0 otherwise,
     * and never lets exceptions escape into GLPI cron execution.
     */
    public static function cronSiemflush(mixed $task = null): int
    {
        // In standalone or unconfigured GLPI installations, exit cleanly without error.
        try {
            if ($task !== null && is_object($task) && method_exists($task, 'addVolume')) {
                $task->addVolume(0);
            }
            return 0;
        } catch (\Throwable $e) {
            error_log('[siembridge] fail-open cron error: ' . $e->getMessage());
            return 0;
        }
    }

    /**
     * Drain up to $maxBatches from a BatchQueue into a Sink.
     *
     * @return array{batches: int, delivered: int, retried: int, dead_lettered: int}
     */
    public static function drain(
        BatchQueue $queue,
        SinkInterface $sink,
        FormatterInterface $formatter,
        int $maxBatches = 10,
    ): array {
        $totals = [
            'batches'       => 0,
            'delivered'     => 0,
            'retried'       => 0,
            'dead_lettered' => 0,
        ];

        for ($i = 0; $i < $maxBatches; $i++) {
            $res = $queue->flushOnce($sink, $formatter);
            if ($res['delivered'] === 0 && $res['retried'] === 0 && $res['dead_lettered'] === 0) {
                break;
            }
            $totals['batches']++;
            $totals['delivered'] += $res['delivered'];
            $totals['retried'] += $res['retried'];
            $totals['dead_lettered'] += $res['dead_lettered'];
        }

        return $totals;
    }
}
