<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Plugin configuration keys, defaults, and GLPI secured-config declarations.
 */
final class Config
{
    public const CONTEXT = 'plugin:siembridge';

    /**
     * Keys encrypted at rest by GLPI via Hooks::SECURED_CONFIGS.
     *
     * @var list<string>
     */
    public const SECURED_KEYS = [
        'webhook_auth_token',
        'dynatrace_api_token',
        'splunk_hec_token',
        'sentinel_bearer_token',
        'webhook_signing_secret',
        'chain_hmac_key',
    ];

    /**
     * Default non-secret configuration values.
     *
     * @return array<string, string>
     */
    public static function defaults(): array
    {
        return [
            'enabled'                    => '0',
            'sink_type'                  => 'file_jsonl',
            'formatter'                  => 'json',
            'webhook_url'                => '',
            'webhook_auth_header'        => 'Authorization',
            'webhook_auth_scheme'        => 'Bearer',
            'dynatrace_url'              => '',
            'file_jsonl_path'            => '',
            'verify_tls'                 => '1',
            'timeout_seconds'            => '5',
            'batch_size'                 => '50',
            'max_retries'                => '5',
            'max_dead_letter'            => '500',
            'backoff_base_seconds'       => '5',
            'backoff_max_seconds'        => '300',
            'syslog_facility'            => '10', // security/authpriv
            'observer_hostname'          => '',
            'environment'                => 'production',
            'hash_chain_enabled'         => '1',
            'compliance_auto_enrich'     => '1',
            'retention_security_days'    => '365',
            'retention_operational_days' => '90',
        ];
    }

    /**
     * Load plugin configuration merged with defaults, transparently decrypting
     * Hooks::SECURED_CONFIGS values via GLPIKey.
     *
     * @return array<string, mixed>
     */
    public static function getAll(): array
    {
        $stored = [];
        if (class_exists(\Config::class) && method_exists(\Config::class, 'getConfigurationValues')) {
            $values = \Config::getConfigurationValues(self::CONTEXT);
            if (is_array($values)) {
                $stored = $values;
            }
        }

        if (class_exists(\GLPIKey::class)) {
            $glpiKey = new \GLPIKey();
            if (method_exists($glpiKey, 'decrypt')) {
                foreach (self::SECURED_KEYS as $securedKey) {
                    if (!isset($stored[$securedKey]) || !is_string($stored[$securedKey]) || $stored[$securedKey] === '') {
                        continue;
                    }
                    try {
                        $decrypted = @$glpiKey->decrypt($stored[$securedKey]);
                        if (is_string($decrypted) && $decrypted !== '') {
                            $stored[$securedKey] = $decrypted;
                        }
                    } catch (\Throwable) {
                        // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                    }
                }
            }
        }

        return array_merge(self::defaults(), $stored);
    }
}
