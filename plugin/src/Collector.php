<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Unified security audit event collector & normalizer for GLPI 11/12 core
 * and the entire 0xNath GLPI plugin ecosystem.
 *
 * Supported sources:
 * - glpi-core (authentication, profile/rights changes)
 * - glpi-documentaliste (RGPD/credential DLP blocks, human approvals)
 * - glpi-vault (secret create, reveal, rotate, revoke)
 * - glpi-hive (n8n HITL approvals, tool calls, policy denials)
 * - glpi-realtime (WebSocket session revocations, auth rejections)
 * - glpi-chatbridge (external channel links, message relay blocks)
 * - glpi-runbooks (automated runbook executions & approval gates)
 */
final class Collector
{
    public const SOURCE_GLPI_CORE      = 'glpi-core';
    public const SOURCE_DOCUMENTALISTE = 'glpi-documentaliste';
    public const SOURCE_VAULT          = 'glpi-vault';
    public const SOURCE_HIVE           = 'glpi-hive';
    public const SOURCE_REALTIME       = 'glpi-realtime';
    public const SOURCE_CHATBRIDGE     = 'glpi-chatbridge';
    public const SOURCE_RUNBOOKS       = 'glpi-runbooks';

    public function __construct(
        private readonly ?BatchQueue $queue = null,
        private readonly ?HashChain $hashChain = null,
        private readonly bool $autoEnrichCompliance = true,
    ) {
    }

    /**
     * Normalize a GLPI core authentication or rights/profile change event.
     *
     * @param array<string, mixed> $context
     */
    public function collectGlpiAuthOrRights(
        string $action,
        string $outcome,
        ?int $actorId = null,
        ?string $actorName = null,
        ?string $actorIp = null,
        ?int $entityId = null,
        ?string $targetType = null,
        ?string $targetId = null,
        array $context = [],
    ): AuditEvent {
        $isPrivilegeChange = str_contains(strtolower($action), 'right')
            || str_contains(strtolower($action), 'profile')
            || str_contains(strtolower($action), 'admin');

        $severity = match (true) {
            $outcome === AuditEvent::OUTCOME_FAILURE && $isPrivilegeChange => AuditEvent::SEVERITY_ERROR,
            $outcome === AuditEvent::OUTCOME_FAILURE                       => AuditEvent::SEVERITY_WARNING,
            $isPrivilegeChange                                             => AuditEvent::SEVERITY_NOTICE,
            default                                                        => AuditEvent::SEVERITY_INFO,
        };

        $event = new AuditEvent(
            sourcePlugin: self::SOURCE_GLPI_CORE,
            category: $isPrivilegeChange ? 'iam' : 'authentication',
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: sprintf('GLPI %s (%s)', $action, $outcome),
            actorId: $actorId,
            actorName: $actorName,
            actorIp: $actorIp,
            entityId: $entityId,
            targetType: $targetType ?? 'User',
            targetId: $targetId,
            correlationId: is_string($context['correlation_id'] ?? null) ? $context['correlation_id'] : null,
            complianceTags: ['NIS2-Art21', 'ISO27001-A.8.15', 'ISO27001-A.8.5'],
            attributes: $context,
        );

        return $this->dispatch($event);
    }

    /**
     * Normalize a glpi-documentaliste RGPD/credential block or approval event.
     *
     * @param array<string, mixed> $context
     */
    public function collectDocumentalisteEvent(
        string $action,
        string $outcome,
        ?int $actorId = null,
        ?string $actorName = null,
        ?int $entityId = null,
        ?string $documentId = null,
        array $context = [],
    ): AuditEvent {
        $isBlock = $outcome === AuditEvent::OUTCOME_BLOCKED
            || str_contains(strtolower($action), 'block')
            || str_contains(strtolower($action), 'dlp');

        $severity = $isBlock ? AuditEvent::SEVERITY_WARNING : AuditEvent::SEVERITY_NOTICE;

        $event = new AuditEvent(
            sourcePlugin: self::SOURCE_DOCUMENTALISTE,
            category: 'dlp',
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: sprintf('glpi-documentaliste %s (%s)', $action, $outcome),
            actorId: $actorId,
            actorName: $actorName,
            actorIp: is_string($context['actor_ip'] ?? null) ? $context['actor_ip'] : null,
            entityId: $entityId,
            targetType: 'Document',
            targetId: $documentId,
            correlationId: is_string($context['correlation_id'] ?? null) ? $context['correlation_id'] : null,
            complianceTags: ['GDPR-Art32', 'NIS2-Art21', 'ISO27001-A.8.12'],
            attributes: $context,
        );

        return $this->dispatch($event);
    }

    /**
     * Normalize a glpi-vault secret lifecycle event (create, reveal, rotate, revoke).
     * Never includes secret plaintext—only metadata (secret_id, scope, actor).
     *
     * @param array<string, mixed> $context
     */
    public function collectVaultEvent(
        string $action,
        string $outcome,
        string $secretId,
        ?int $actorId = null,
        ?string $actorName = null,
        ?string $actorIp = null,
        ?int $entityId = null,
        array $context = [],
    ): AuditEvent {
        $normalizedAction = strtolower(trim($action));
        $severity = match (true) {
            $outcome === AuditEvent::OUTCOME_BLOCKED || $outcome === AuditEvent::OUTCOME_FAILURE => AuditEvent::SEVERITY_WARNING,
            str_contains($normalizedAction, 'revoke') => AuditEvent::SEVERITY_NOTICE,
            str_contains($normalizedAction, 'reveal') => AuditEvent::SEVERITY_NOTICE,
            default                                   => AuditEvent::SEVERITY_INFO,
        };

        $event = new AuditEvent(
            sourcePlugin: self::SOURCE_VAULT,
            category: 'secrets',
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: sprintf('glpi-vault %s on secret %s (%s)', $action, $secretId, $outcome),
            actorId: $actorId,
            actorName: $actorName,
            actorIp: $actorIp,
            entityId: $entityId,
            targetType: 'VaultSecret',
            targetId: $secretId,
            correlationId: is_string($context['correlation_id'] ?? null) ? $context['correlation_id'] : null,
            complianceTags: ['NIS2-Art21', 'ISO27001-A.8.24', 'ISO27001-A.8.15'],
            attributes: $context,
        );

        return $this->dispatch($event);
    }

    /**
     * Normalize a glpi-hive n8n HITL approval or AI/automation tool call event.
     *
     * @param array<string, mixed> $context
     */
    public function collectHiveEvent(
        string $action,
        string $outcome,
        ?int $actorId = null,
        ?string $actorName = null,
        ?int $entityId = null,
        ?string $workflowOrToolId = null,
        array $context = [],
    ): AuditEvent {
        $severity = match ($outcome) {
            AuditEvent::OUTCOME_BLOCKED => AuditEvent::SEVERITY_WARNING,
            AuditEvent::OUTCOME_FAILURE => AuditEvent::SEVERITY_ERROR,
            default                     => AuditEvent::SEVERITY_NOTICE,
        };

        $event = new AuditEvent(
            sourcePlugin: self::SOURCE_HIVE,
            category: 'automation',
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: sprintf('glpi-hive %s (%s)', $action, $outcome),
            actorId: $actorId,
            actorName: $actorName,
            actorIp: is_string($context['actor_ip'] ?? null) ? $context['actor_ip'] : null,
            entityId: $entityId,
            targetType: 'HiveWorkflow',
            targetId: $workflowOrToolId,
            correlationId: is_string($context['correlation_id'] ?? null) ? $context['correlation_id'] : null,
            complianceTags: ['NIS2-Art21', 'ISO27001-A.8.15', 'EU-AI-Act-Art12'],
            attributes: $context,
        );

        return $this->dispatch($event);
    }

    /**
     * Normalize a glpi-realtime WebSocket session revocation or auth event.
     *
     * @param array<string, mixed> $context
     */
    public function collectRealtimeEvent(
        string $action,
        string $outcome,
        ?int $actorId = null,
        ?string $actorName = null,
        ?string $actorIp = null,
        ?int $entityId = null,
        ?string $targetUserId = null,
        array $context = [],
    ): AuditEvent {
        $isRevocation = str_contains(strtolower($action), 'revok')
            || str_contains(strtolower($action), 'disconnect');

        $severity = match (true) {
            $outcome === AuditEvent::OUTCOME_FAILURE || $outcome === AuditEvent::OUTCOME_BLOCKED => AuditEvent::SEVERITY_WARNING,
            $isRevocation => AuditEvent::SEVERITY_NOTICE,
            default       => AuditEvent::SEVERITY_INFO,
        };

        $event = new AuditEvent(
            sourcePlugin: self::SOURCE_REALTIME,
            category: 'session',
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: sprintf('glpi-realtime %s (%s)', $action, $outcome),
            actorId: $actorId,
            actorName: $actorName,
            actorIp: $actorIp,
            entityId: $entityId,
            targetType: 'RealtimeSession',
            targetId: $targetUserId,
            correlationId: is_string($context['correlation_id'] ?? null) ? $context['correlation_id'] : null,
            complianceTags: ['NIS2-Art21', 'ISO27001-A.8.15', 'ISO27001-A.8.20'],
            attributes: $context,
        );

        return $this->dispatch($event);
    }

    /**
     * Generic ecosystem collector for glpi-chatbridge, glpi-runbooks, or third-party plugins.
     *
     * @param list<string> $complianceTags
     * @param array<string, mixed> $attributes
     */
    public function collectPluginEvent(
        string $sourcePlugin,
        string $category,
        string $action,
        string $outcome,
        string $severity,
        string $message,
        ?int $actorId = null,
        ?string $actorName = null,
        ?string $actorIp = null,
        ?int $entityId = null,
        ?string $targetType = null,
        ?string $targetId = null,
        ?string $correlationId = null,
        array $complianceTags = ['NIS2-Art21', 'ISO27001-A.8.15'],
        array $attributes = [],
    ): AuditEvent {
        $event = new AuditEvent(
            sourcePlugin: $sourcePlugin,
            category: $category,
            action: $action,
            outcome: $outcome,
            severity: $severity,
            message: $message,
            actorId: $actorId,
            actorName: $actorName,
            actorIp: $actorIp,
            entityId: $entityId,
            targetType: $targetType,
            targetId: $targetId,
            correlationId: $correlationId,
            complianceTags: $complianceTags,
            attributes: $attributes,
        );

        return $this->dispatch($event);
    }

    /**
     * Fail-open compliance enrichment, hash chaining, and enqueue into the configured BatchQueue.
     */
    private function dispatch(AuditEvent $event): AuditEvent
    {
        if ($this->autoEnrichCompliance) {
            try {
                $event = ComplianceMapper::enrichEvent($event);
            } catch (\Throwable $e) {
                error_log('[siembridge] fail-open compliance enrichment error: ' . $e->getMessage());
            }
        }

        if ($this->hashChain !== null) {
            try {
                $this->hashChain->append($event);
            } catch (\Throwable $e) {
                error_log('[siembridge] fail-open hash chain error: ' . $e->getMessage());
            }
        }

        if ($this->queue !== null) {
            try {
                $this->queue->enqueue($event);
            } catch (\Throwable $e) {
                error_log('[siembridge] fail-open collector enqueue error: ' . $e->getMessage());
            }
        }

        return $event;
    }
}
