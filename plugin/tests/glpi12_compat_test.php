<?php

declare(strict_types=1);

/**
 * GLPI 12 runtime compatibility regression test for glpi-siem-bridge.
 *
 * Simulates GLPI 12.0.2 where Glpi\Plugin\Hooks::CSRF_COMPLIANT was removed.
 */

namespace Glpi\Plugin {
    if (!class_exists(Hooks::class)) {
        class Hooks
        {
            public const SECURED_CONFIGS = 'secured_configs';
        }
    }
}

namespace {
    if (!class_exists('Config', false)) {
        final class Config
        {
            /** @var array<string, array<string, mixed>> */
            public static array $store = [];

            /** @return array<string, mixed> */
            public static function getConfigurationValues(string $context): array
            {
                return self::$store[$context] ?? [];
            }

            /** @param array<string, mixed> $values */
            public static function setConfigurationValues(string $context, array $values): void
            {
                self::$store[$context] = array_merge(self::$store[$context] ?? [], $values);
            }
        }
    }

    if (!class_exists('GLPIKey', false)) {
        final class GLPIKey
        {
            public function decrypt(?string $value): ?string
            {
                if ($value === null || $value === '') {
                    return $value;
                }
                return str_starts_with($value, 'ENC:') ? substr($value, 4) : '';
            }
        }
    }

    require_once __DIR__ . '/bootstrap.php';
    require_once dirname(__DIR__) . '/setup.php';

    assert(!defined(\Glpi\Plugin\Hooks::class . '::CSRF_COMPLIANT'), 'Test must simulate GLPI 12 without CSRF_COMPLIANT');

    global $PLUGIN_HOOKS;
    $PLUGIN_HOOKS = [];

    plugin_init_siembridge();

    if (($PLUGIN_HOOKS['secured_configs']['siembridge'] ?? null) !== \GlpiPlugin\SiemBridge\Config::SECURED_KEYS) {
        fwrite(STDERR, "FAIL: secured_configs not registered on GLPI 12\n");
        exit(1);
    }

    if (($PLUGIN_HOOKS['add_css']['siembridge'] ?? null) !== ['css/siembridge.css']) {
        fwrite(STDERR, "FAIL: add_css must be relative to public/ (css/siembridge.css)\n");
        exit(1);
    }

    if (($PLUGIN_HOOKS['add_javascript']['siembridge'] ?? null) !== ['js/siembridge.js']) {
        fwrite(STDERR, "FAIL: add_javascript must be relative to public/ (js/siembridge.js)\n");
        exit(1);
    }

    $meta = plugin_version_siembridge();
    if (($meta['requirements']['glpi']['min'] ?? '') !== '11.0.0' || version_compare((string) ($meta['requirements']['glpi']['max'] ?? '0'), '12.0.99', '<')) {
        fwrite(STDERR, "FAIL: invalid GLPI version requirements\n");
        exit(1);
    }

    // SECURED_CONFIGS values encrypted at rest by GLPIKey must be decrypted on Config::getAll(),
    // while plaintext values fall back gracefully.
    \Config::setConfigurationValues(\GlpiPlugin\SiemBridge\Config::CONTEXT, [
        'chain_hmac_key'      => 'ENC:hmac-seal-key-123',
        'dynatrace_api_token' => 'plaintext-dt-token',
        'sink_type'           => 'dynatrace_grail',
    ]);
    $cfg = \GlpiPlugin\SiemBridge\Config::getAll();
    if (($cfg['chain_hmac_key'] ?? '') !== 'hmac-seal-key-123') {
        fwrite(STDERR, "FAIL: chain_hmac_key was not decrypted via GLPIKey\n");
        exit(1);
    }
    if (($cfg['dynatrace_api_token'] ?? '') !== 'plaintext-dt-token') {
        fwrite(STDERR, "FAIL: plaintext fallback failed for dynatrace_api_token\n");
        exit(1);
    }
    if (($cfg['sink_type'] ?? '') !== 'dynatrace_grail') {
        fwrite(STDERR, "FAIL: non-secured config value altered\n");
        exit(1);
    }

    echo "OK: glpi12_compat_test (siembridge)\n";
}
