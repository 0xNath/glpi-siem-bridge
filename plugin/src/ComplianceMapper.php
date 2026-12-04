<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Compliance Control Mapping engine for NIS2 (Art. 21.2(a)-(j)),
 * ISO/IEC 27001:2022 (Annex A.5 / A.8), and SOC 2 (CC6 / CC7).
 *
 * Maps normalized audit event categories to structured regulatory controls
 * and produces per-framework readiness / coverage summary reports.
 */
final class ComplianceMapper
{
    public const FRAMEWORK_NIS2     = 'nis2';
    public const FRAMEWORK_ISO27001 = 'iso27001';
    public const FRAMEWORK_SOC2     = 'soc2';

    public const CATEGORY_AUTH                  = 'auth';
    public const CATEGORY_PRIVILEGE_CHANGE      = 'privilege_change';
    public const CATEGORY_SECRET_ACCESS         = 'secret_access';
    public const CATEGORY_CHANGE_WAIVER         = 'change_waiver';
    public const CATEGORY_ONBOARDING_REVOCATION = 'onboarding_revocation';
    public const CATEGORY_AI_TOOL_CALL          = 'ai_tool_call';
    public const CATEGORY_CONFIG_CHANGE         = 'config_change';
    public const CATEGORY_CMDB_SHADOW_IT        = 'cmdb_shadow_it';

    /**
     * Canonical category aliases (including v0.1.0 categories for full compatibility).
     *
     * @var array<string, string>
     */
    private const CATEGORY_ALIASES = [
        'auth'                  => self::CATEGORY_AUTH,
        'authentication'        => self::CATEGORY_AUTH,
        'login'                 => self::CATEGORY_AUTH,
        'session'               => self::CATEGORY_AUTH,
        'privilege_change'      => self::CATEGORY_PRIVILEGE_CHANGE,
        'iam'                   => self::CATEGORY_PRIVILEGE_CHANGE,
        'rbac'                  => self::CATEGORY_PRIVILEGE_CHANGE,
        'secret_access'         => self::CATEGORY_SECRET_ACCESS,
        'secrets'               => self::CATEGORY_SECRET_ACCESS,
        'vault'                 => self::CATEGORY_SECRET_ACCESS,
        'dlp'                   => self::CATEGORY_SECRET_ACCESS,
        'change_waiver'         => self::CATEGORY_CHANGE_WAIVER,
        'change'                => self::CATEGORY_CHANGE_WAIVER,
        'waiver'                => self::CATEGORY_CHANGE_WAIVER,
        'cab'                   => self::CATEGORY_CHANGE_WAIVER,
        'onboarding_revocation' => self::CATEGORY_ONBOARDING_REVOCATION,
        'onboarding'            => self::CATEGORY_ONBOARDING_REVOCATION,
        'offboarding'           => self::CATEGORY_ONBOARDING_REVOCATION,
        'revocation'            => self::CATEGORY_ONBOARDING_REVOCATION,
        'lifecycle'             => self::CATEGORY_ONBOARDING_REVOCATION,
        'ai_tool_call'          => self::CATEGORY_AI_TOOL_CALL,
        'automation'            => self::CATEGORY_AI_TOOL_CALL,
        'ai'                    => self::CATEGORY_AI_TOOL_CALL,
        'hive'                  => self::CATEGORY_AI_TOOL_CALL,
        'runbook'               => self::CATEGORY_AI_TOOL_CALL,
        'config_change'         => self::CATEGORY_CONFIG_CHANGE,
        'configuration'         => self::CATEGORY_CONFIG_CHANGE,
        'config'                => self::CATEGORY_CONFIG_CHANGE,
        'system'                => self::CATEGORY_CONFIG_CHANGE,
        'cmdb_shadow_it'        => self::CATEGORY_CMDB_SHADOW_IT,
        'cmdb'                  => self::CATEGORY_CMDB_SHADOW_IT,
        'shadow_it'             => self::CATEGORY_CMDB_SHADOW_IT,
        'asset'                 => self::CATEGORY_CMDB_SHADOW_IT,
    ];

    /**
     * Control catalog descriptions per framework.
     *
     * @var array<string, array<string, string>>
     */
    private const CONTROL_CATALOG = [
        self::FRAMEWORK_NIS2 => [
            'NIS2-Art21.2(a)' => 'Risk analysis and information system security policies',
            'NIS2-Art21.2(b)' => 'Incident handling and security event monitoring',
            'NIS2-Art21.2(c)' => 'Business continuity and crisis management',
            'NIS2-Art21.2(d)' => 'Supply chain and third-party/AI tool security',
            'NIS2-Art21.2(e)' => 'Security in network and information systems acquisition, development and maintenance',
            'NIS2-Art21.2(f)' => 'Policies and procedures to assess cybersecurity risk-management effectiveness',
            'NIS2-Art21.2(g)' => 'Basic cyber hygiene practices and cybersecurity training',
            'NIS2-Art21.2(h)' => 'Policies and procedures regarding the use of cryptography and encryption',
            'NIS2-Art21.2(i)' => 'Human resources security, access control policies and asset management',
            'NIS2-Art21.2(j)' => 'Use of multi-factor authentication and secured communications',
        ],
        self::FRAMEWORK_ISO27001 => [
            'ISO27001-A.5.9'  => 'Inventory of information and other associated assets',
            'ISO27001-A.5.15' => 'Access control',
            'ISO27001-A.5.16' => 'Identity management',
            'ISO27001-A.5.17' => 'Authentication information',
            'ISO27001-A.5.18' => 'Access rights',
            'ISO27001-A.8.2'  => 'Privileged access rights',
            'ISO27001-A.8.5'  => 'Secure authentication',
            'ISO27001-A.8.9'  => 'Configuration management',
            'ISO27001-A.8.12' => 'Data leakage prevention',
            'ISO27001-A.8.15' => 'Logging',
            'ISO27001-A.8.24' => 'Use of cryptography',
            'ISO27001-A.8.32' => 'Change management',
        ],
        self::FRAMEWORK_SOC2 => [
            'SOC2-CC6.1' => 'Logical and physical access controls',
            'SOC2-CC6.2' => 'Prior to issuing system credentials and granting system access, registered and authorized',
            'SOC2-CC6.3' => 'Role-based access and least-privilege provisioning/revocation',
            'SOC2-CC6.6' => 'Logical access security measures against threats outside system boundaries',
            'SOC2-CC6.7' => 'Transmission and movement of protected data / secrets',
            'SOC2-CC7.1' => 'Detection and monitoring of configuration changes and unauthorized assets',
            'SOC2-CC7.2' => 'Monitoring of system components for anomalies and security events',
            'SOC2-CC7.3' => 'Evaluation of security events to determine incidents',
        ],
    ];

    /**
     * Category-to-framework control mappings.
     *
     * @var array<string, array{nis2: list<string>, iso27001: list<string>, soc2: list<string>}>
     */
    private const CATEGORY_MAPPINGS = [
        self::CATEGORY_AUTH => [
            'nis2'     => ['NIS2-Art21.2(b)', 'NIS2-Art21.2(i)', 'NIS2-Art21.2(j)'],
            'iso27001' => ['ISO27001-A.5.17', 'ISO27001-A.8.5', 'ISO27001-A.8.15'],
            'soc2'     => ['SOC2-CC6.1', 'SOC2-CC6.6', 'SOC2-CC7.2'],
        ],
        self::CATEGORY_PRIVILEGE_CHANGE => [
            'nis2'     => ['NIS2-Art21.2(a)', 'NIS2-Art21.2(i)'],
            'iso27001' => ['ISO27001-A.5.15', 'ISO27001-A.5.18', 'ISO27001-A.8.2', 'ISO27001-A.8.15'],
            'soc2'     => ['SOC2-CC6.1', 'SOC2-CC6.3', 'SOC2-CC7.2'],
        ],
        self::CATEGORY_SECRET_ACCESS => [
            'nis2'     => ['NIS2-Art21.2(h)', 'NIS2-Art21.2(i)'],
            'iso27001' => ['ISO27001-A.8.12', 'ISO27001-A.8.15', 'ISO27001-A.8.24'],
            'soc2'     => ['SOC2-CC6.1', 'SOC2-CC6.7', 'SOC2-CC7.2'],
        ],
        self::CATEGORY_CHANGE_WAIVER => [
            'nis2'     => ['NIS2-Art21.2(a)', 'NIS2-Art21.2(e)', 'NIS2-Art21.2(f)'],
            'iso27001' => ['ISO27001-A.8.15', 'ISO27001-A.8.32'],
            'soc2'     => ['SOC2-CC7.1', 'SOC2-CC7.3'],
        ],
        self::CATEGORY_ONBOARDING_REVOCATION => [
            'nis2'     => ['NIS2-Art21.2(g)', 'NIS2-Art21.2(i)'],
            'iso27001' => ['ISO27001-A.5.16', 'ISO27001-A.5.18', 'ISO27001-A.8.15'],
            'soc2'     => ['SOC2-CC6.2', 'SOC2-CC6.3'],
        ],
        self::CATEGORY_AI_TOOL_CALL => [
            'nis2'     => ['NIS2-Art21.2(b)', 'NIS2-Art21.2(d)', 'NIS2-Art21.2(f)'],
            'iso27001' => ['ISO27001-A.5.15', 'ISO27001-A.8.15', 'ISO27001-A.8.32'],
            'soc2'     => ['SOC2-CC6.1', 'SOC2-CC7.2', 'SOC2-CC7.3'],
        ],
        self::CATEGORY_CONFIG_CHANGE => [
            'nis2'     => ['NIS2-Art21.2(c)', 'NIS2-Art21.2(e)'],
            'iso27001' => ['ISO27001-A.8.9', 'ISO27001-A.8.15', 'ISO27001-A.8.32'],
            'soc2'     => ['SOC2-CC7.1', 'SOC2-CC7.2'],
        ],
        self::CATEGORY_CMDB_SHADOW_IT => [
            'nis2'     => ['NIS2-Art21.2(a)', 'NIS2-Art21.2(b)', 'NIS2-Art21.2(i)'],
            'iso27001' => ['ISO27001-A.5.9', 'ISO27001-A.8.9', 'ISO27001-A.8.15'],
            'soc2'     => ['SOC2-CC7.1', 'SOC2-CC7.2', 'SOC2-CC7.3'],
        ],
    ];

    /**
     * Normalize an incoming event category string to a canonical ComplianceMapper category.
     */
    public static function normalizeCategory(string $category): string
    {
        $key = strtolower(trim($category));
        return self::CATEGORY_ALIASES[$key] ?? self::CATEGORY_CONFIG_CHANGE;
    }

    /**
     * Return all supported canonical categories.
     *
     * @return list<string>
     */
    public static function supportedCategories(): array
    {
        return array_keys(self::CATEGORY_MAPPINGS);
    }

    /**
     * Return the full control catalog for a given framework (or all frameworks).
     *
     * @return array<string, array<string, string>>
     */
    public static function getControlCatalog(): array
    {
        return self::CONTROL_CATALOG;
    }

    /**
     * Map an event category to structured compliance controls across NIS2, ISO 27001:2022, and SOC 2.
     *
     * @return array{
     *     canonical_category: string,
     *     nis2: list<array{id: string, title: string}>,
     *     iso27001: list<array{id: string, title: string}>,
     *     soc2: list<array{id: string, title: string}>
     * }
     */
    public static function mapCategory(string $category): array
    {
        $canonical = self::normalizeCategory($category);
        $mapping = self::CATEGORY_MAPPINGS[$canonical];

        return [
            'canonical_category' => $canonical,
            'nis2'               => self::hydrateControls(self::FRAMEWORK_NIS2, $mapping['nis2']),
            'iso27001'           => self::hydrateControls(self::FRAMEWORK_ISO27001, $mapping['iso27001']),
            'soc2'               => self::hydrateControls(self::FRAMEWORK_SOC2, $mapping['soc2']),
        ];
    }

    /**
     * Return a flat deduplicated list of compliance control tag IDs for a category.
     *
     * @return list<string>
     */
    public static function tagsForCategory(string $category): array
    {
        $canonical = self::normalizeCategory($category);
        $mapping = self::CATEGORY_MAPPINGS[$canonical];

        return array_values(array_unique(array_merge(
            $mapping['nis2'],
            $mapping['iso27001'],
            $mapping['soc2']
        )));
    }

    /**
     * Enrich an AuditEvent with mapped NIS2, ISO 27001:2022, and SOC 2 compliance tags
     * while preserving all existing tags and the unconditional SecretScrubber invariant.
     */
    public static function enrichEvent(AuditEvent $event): AuditEvent
    {
        $mappedTags = self::tagsForCategory($event->category);
        $mergedTags = array_values(array_unique(array_merge($event->complianceTags, $mappedTags)));

        $attributes = $event->attributes;
        $attributes['compliance_category'] = self::normalizeCategory($event->category);

        return new AuditEvent(
            sourcePlugin: $event->sourcePlugin,
            category: $event->category,
            action: $event->action,
            outcome: $event->outcome,
            severity: $event->severity,
            message: $event->message,
            actorId: $event->actorId,
            actorName: $event->actorName,
            actorIp: $event->actorIp,
            entityId: $event->entityId,
            targetType: $event->targetType,
            targetId: $event->targetId,
            correlationId: $event->correlationId,
            complianceTags: $mergedTags,
            attributes: $attributes,
            eventId: $event->eventId,
            timestamp: $event->timestamp,
        );
    }

    /**
     * Generate a per-framework readiness and control coverage summary report
     * from a collection of AuditEvent objects or persisted event arrays.
     *
     * @param list<AuditEvent|array<string, mixed>> $events
     * @return array{
     *     total_events: int,
     *     categories_seen: array<string, int>,
     *     frameworks: array<string, array{
     *         total_controls: int,
     *         covered_count: int,
     *         coverage_percent: float,
     *         covered_controls: array<string, array{title: string, event_count: int}>,
     *         uncovered_controls: array<string, string>
     *     }>
     * }
     */
    public static function generateReadinessReport(array $events): array
    {
        $categoriesSeen = [];
        $controlHits = [
            self::FRAMEWORK_NIS2     => [],
            self::FRAMEWORK_ISO27001 => [],
            self::FRAMEWORK_SOC2     => [],
        ];

        foreach ($events as $event) {
            if ($event instanceof AuditEvent) {
                $category = $event->category;
                $existingTags = $event->complianceTags;
            } elseif (is_array($event)) {
                $category = is_string($event['category'] ?? null) ? $event['category'] : 'config_change';
                $existingTags = is_array($event['compliance_tags'] ?? null) ? $event['compliance_tags'] : [];
            } else {
                continue;
            }

            $canonical = self::normalizeCategory($category);
            $categoriesSeen[$canonical] = ($categoriesSeen[$canonical] ?? 0) + 1;

            $mapping = self::CATEGORY_MAPPINGS[$canonical];
            foreach ([self::FRAMEWORK_NIS2, self::FRAMEWORK_ISO27001, self::FRAMEWORK_SOC2] as $fw) {
                $matched = $mapping[$fw];
                foreach ($existingTags as $tag) {
                    if (is_string($tag) && isset(self::CONTROL_CATALOG[$fw][$tag])) {
                        $matched[] = $tag;
                    }
                }
                foreach (array_unique($matched) as $controlId) {
                    $controlHits[$fw][$controlId] = ($controlHits[$fw][$controlId] ?? 0) + 1;
                }
            }
        }

        $frameworks = [];
        foreach (self::CONTROL_CATALOG as $fw => $catalog) {
            $covered = [];
            $uncovered = [];
            foreach ($catalog as $controlId => $title) {
                if (isset($controlHits[$fw][$controlId])) {
                    $covered[$controlId] = [
                        'title'       => $title,
                        'event_count' => $controlHits[$fw][$controlId],
                    ];
                } else {
                    $uncovered[$controlId] = $title;
                }
            }

            $total = count($catalog);
            $coveredCount = count($covered);
            $coveragePercent = $total > 0 ? round(($coveredCount / $total) * 100.0, 2) : 0.0;

            $frameworks[$fw] = [
                'total_controls'     => $total,
                'covered_count'      => $coveredCount,
                'coverage_percent'   => $coveragePercent,
                'covered_controls'   => $covered,
                'uncovered_controls' => $uncovered,
            ];
        }

        ksort($categoriesSeen);

        return [
            'total_events'    => count($events),
            'categories_seen' => $categoriesSeen,
            'frameworks'      => $frameworks,
        ];
    }

    /**
     * @param list<string> $controlIds
     * @return list<array{id: string, title: string}>
     */
    private static function hydrateControls(string $framework, array $controlIds): array
    {
        $result = [];
        $catalog = self::CONTROL_CATALOG[$framework] ?? [];
        foreach ($controlIds as $id) {
            $result[] = [
                'id'    => $id,
                'title' => $catalog[$id] ?? $id,
            ];
        }
        return $result;
    }
}
