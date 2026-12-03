<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Sink;

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;

/**
 * Contract for fail-open SIEM delivery sinks.
 *
 * Implementations MUST NEVER throw uncaught exceptions into GLPI request
 * lifecycles; transport or I/O failures MUST return SinkResult::failure().
 */
interface SinkInterface
{
    public function getName(): string;

    /**
     * Deliver a batch of normalized audit events.
     *
     * @param list<AuditEvent> $events
     */
    public function sendBatch(array $events, FormatterInterface $formatter): SinkResult;
}
