<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;
use GlpiPlugin\SiemBridge\Sink\SinkInterface;

/**
 * Fail-open asynchronous batch queue with exponential backoff and bounded dead-letter storage.
 *
 * Guarantees:
 * - Enqueueing never throws or blocks GLPI requests.
 * - Transient sink failures trigger exponential backoff: base * 2^(attempts-1), capped at maxBackoff.
 * - Permanent failures or retries exceeding maxRetries move events to a bounded dead-letter ring
 *   (capped at maxDeadLetter) so disk/memory cannot grow unbounded during prolonged SIEM outages.
 */
final class BatchQueue
{
    /**
     * @var list<array{event: AuditEvent, attempts: int, next_attempt_at: int, last_error: ?string}>
     */
    private array $pending = [];

    /**
     * @var list<array{event: AuditEvent, attempts: int, failed_at: int, error: string}>
     */
    private array $deadLetters = [];

    private int $droppedDeadLetters = 0;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock Optional monotonic/epoch clock for deterministic testing
     */
    public function __construct(
        private readonly int $batchSize = 50,
        private readonly int $maxRetries = 5,
        private readonly int $maxDeadLetter = 500,
        private readonly int $backoffBaseSeconds = 5,
        private readonly int $backoffMaxSeconds = 300,
        private readonly int $maxPending = 10000,
        ?callable $clock = null,
    ) {
        $this->clock = $clock ?? static fn (): int => time();
    }

    public function enqueue(AuditEvent $event): bool
    {
        if (count($this->pending) >= $this->maxPending) {
            // Fail-open backpressure: move oldest pending item to dead-letter rather than crashing GLPI
            $evicted = array_shift($this->pending);
            if ($evicted !== null) {
                $this->recordDeadLetter($evicted['event'], $evicted['attempts'], 'pending_queue_overflow');
            }
        }

        $this->pending[] = [
            'event'           => $event,
            'attempts'        => 0,
            'next_attempt_at' => 0,
            'last_error'      => null,
        ];

        return true;
    }

    public function getPendingCount(): int
    {
        return count($this->pending);
    }

    public function getDeadLetterCount(): int
    {
        return count($this->deadLetters);
    }

    public function getDroppedDeadLetterCount(): int
    {
        return $this->droppedDeadLetters;
    }

    /**
     * @return list<array{event: AuditEvent, attempts: int, failed_at: int, error: string}>
     */
    public function getDeadLetters(): array
    {
        return $this->deadLetters;
    }

    /**
     * Compute exponential backoff delay in seconds for the given attempt number (1-indexed).
     */
    public function computeBackoffSeconds(int $attempt): int
    {
        $exp = max(0, $attempt - 1);
        $delay = $this->backoffBaseSeconds * (int) pow(2, min($exp, 20));
        return min($this->backoffMaxSeconds, max(1, $delay));
    }

    /**
     * Flush up to one batch of due events to the provided sink.
     *
     * @return array{delivered: int, retried: int, dead_lettered: int, deferred: int}
     */
    public function flushOnce(SinkInterface $sink, FormatterInterface $formatter): array
    {
        $now = ($this->clock)();
        $due = [];
        $remaining = [];

        foreach ($this->pending as $entry) {
            if (count($due) < $this->batchSize && $entry['next_attempt_at'] <= $now) {
                $due[] = $entry;
            } else {
                $remaining[] = $entry;
            }
        }

        if ($due === []) {
            return [
                'delivered'     => 0,
                'retried'       => 0,
                'dead_lettered' => 0,
                'deferred'      => count($remaining),
            ];
        }

        $events = array_map(static fn (array $e): AuditEvent => $e['event'], $due);

        try {
            $result = $sink->sendBatch($events, $formatter);
        } catch (\Throwable $e) {
            // Even if a custom sink violates SinkInterface and throws, remain fail-open
            $result = Sink\SinkResult::failure('Uncaught sink exception: ' . $e->getMessage(), null, true);
        }

        if ($result->ok) {
            $this->pending = $remaining;
            return [
                'delivered'     => count($events),
                'retried'       => 0,
                'dead_lettered' => 0,
                'deferred'      => count($remaining),
            ];
        }

        $retried = 0;
        $deadLettered = 0;
        $err = $result->error ?? 'unknown_sink_error';

        foreach ($due as $entry) {
            $attempts = $entry['attempts'] + 1;
            if (!$result->retryable || $attempts > $this->maxRetries) {
                $this->recordDeadLetter($entry['event'], $attempts, $err);
                $deadLettered++;
            } else {
                $delay = $this->computeBackoffSeconds($attempts);
                $remaining[] = [
                    'event'           => $entry['event'],
                    'attempts'        => $attempts,
                    'next_attempt_at' => $now + $delay,
                    'last_error'      => $err,
                ];
                $retried++;
            }
        }

        $this->pending = $remaining;

        return [
            'delivered'     => 0,
            'retried'       => $retried,
            'dead_lettered' => $deadLettered,
            'deferred'      => count($remaining),
        ];
    }

    private function recordDeadLetter(AuditEvent $event, int $attempts, string $error): void
    {
        if ($this->maxDeadLetter <= 0) {
            $this->droppedDeadLetters++;
            return;
        }

        while (count($this->deadLetters) >= $this->maxDeadLetter) {
            array_shift($this->deadLetters);
            $this->droppedDeadLetters++;
        }

        $this->deadLetters[] = [
            'event'     => $event,
            'attempts'  => $attempts,
            'failed_at' => ($this->clock)(),
            'error'     => $error,
        ];
    }
}
