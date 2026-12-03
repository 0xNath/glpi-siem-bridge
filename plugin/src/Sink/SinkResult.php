<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Sink;

/**
 * Result of a sink delivery attempt.
 */
final class SinkResult
{
    public function __construct(
        public readonly bool $ok,
        public readonly int $deliveredCount,
        public readonly ?int $statusCode = null,
        public readonly ?string $error = null,
        public readonly bool $retryable = false,
    ) {
    }

    public static function success(int $deliveredCount, ?int $statusCode = 200): self
    {
        return new self(
            ok: true,
            deliveredCount: $deliveredCount,
            statusCode: $statusCode,
            error: null,
            retryable: false,
        );
    }

    public static function failure(string $error, ?int $statusCode = null, bool $retryable = true): self
    {
        return new self(
            ok: false,
            deliveredCount: 0,
            statusCode: $statusCode,
            error: $error,
            retryable: $retryable,
        );
    }
}
