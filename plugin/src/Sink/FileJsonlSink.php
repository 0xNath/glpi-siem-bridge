<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Sink;

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;

/**
 * Fail-open append-only JSONL / line-oriented file sink.
 *
 * Designed for local log shippers (Wazuh agent, Fluent Bit, Filebeat, rsyslog)
 * tailing an append-only audit file with exclusive file locks (LOCK_EX).
 */
final class FileJsonlSink implements SinkInterface
{
    public function __construct(
        private readonly string $filePath,
        private readonly int $maxFileSizeBytes = 0, // 0 = no rotation
        private readonly int $fileMode = 0640,
    ) {
    }

    public function getName(): string
    {
        return 'file_jsonl';
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function sendBatch(array $events, FormatterInterface $formatter): SinkResult
    {
        if ($events === []) {
            return SinkResult::success(0, 200);
        }

        if (trim($this->filePath) === '') {
            return SinkResult::failure('File sink path is empty', null, false);
        }

        try {
            $dir = dirname($this->filePath);
            if (!is_dir($dir)) {
                if (!@mkdir($dir, 0750, true) && !is_dir($dir)) {
                    return SinkResult::failure('Unable to create log directory: ' . $dir, null, true);
                }
            }

            if ($this->maxFileSizeBytes > 0 && is_file($this->filePath)) {
                clearstatcache(true, $this->filePath);
                $size = @filesize($this->filePath);
                if (is_int($size) && $size >= $this->maxFileSizeBytes) {
                    @rename($this->filePath, $this->filePath . '.1');
                }
            }

            $lines = [];
            foreach ($events as $event) {
                $lines[] = $formatter->format($event);
            }
            $payload = implode("\n", $lines) . "\n";

            $isNew = !is_file($this->filePath);
            $bytes = @file_put_contents($this->filePath, $payload, FILE_APPEND | LOCK_EX);
            if ($bytes === false) {
                return SinkResult::failure('Failed writing to file sink: ' . $this->filePath, null, true);
            }

            if ($isNew) {
                @chmod($this->filePath, $this->fileMode);
            }

            return SinkResult::success(count($events), 200);
        } catch (\Throwable $e) {
            return SinkResult::failure('File sink exception: ' . $e->getMessage(), null, true);
        }
    }
}
