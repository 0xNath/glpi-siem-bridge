<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Formatter;

use GlpiPlugin\SiemBridge\AuditEvent;

interface FormatterInterface
{
    public function getName(): string;

    public function getContentType(): string;

    /**
     * Format a single AuditEvent into a serialized string representation.
     */
    public function format(AuditEvent $event): string;

    /**
     * Format a batch of AuditEvents for wire/file delivery.
     *
     * @param list<AuditEvent> $events
     */
    public function formatBatch(array $events): string;
}
