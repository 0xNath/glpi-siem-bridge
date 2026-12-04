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

    echo "OK: glpi12_compat_test (siembridge)\n";
}
