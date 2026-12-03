<?php

declare(strict_types=1);

use Glpi\Plugin\Hooks;
use GlpiPlugin\SiemBridge\Config;
use GlpiPlugin\SiemBridge\CronFlush;

define('PLUGIN_SIEMBRIDGE_VERSION', '0.1.0');
define('PLUGIN_SIEMBRIDGE_MIN_GLPI', '11.0.0');
define('PLUGIN_SIEMBRIDGE_MAX_GLPI', '12.99.99');

/**
 * Initialize the siembridge plugin hooks.
 *
 * Strictly fail-open: any initialization error is logged and swallowed so GLPI
 * boot and user requests are never interrupted.
 */
function plugin_init_siembridge(): void
{
    global $PLUGIN_HOOKS;

    try {
        $PLUGIN_HOOKS['csrf_compliant']['siembridge'] = true;

        $securedHook = class_exists(Hooks::class) ? Hooks::SECURED_CONFIGS : 'secured_configs';
        $PLUGIN_HOOKS[$securedHook]['siembridge'] = Config::SECURED_KEYS;

        if (class_exists('Plugin') && Plugin::isPluginActive('siembridge')) {
            if (class_exists('CronTask')) {
                CronTask::register(
                    CronFlush::class,
                    CronFlush::TASK_NAME,
                    60,
                    [
                        'comment'   => 'Flush queued GLPI security audit events to configured SIEM sinks',
                        'mode'      => CronTask::MODE_EXTERNAL,
                        'allowmode' => CronTask::MODE_INTERNAL | CronTask::MODE_EXTERNAL,
                    ]
                );
            }
        }
    } catch (\Throwable $e) {
        error_log('[siembridge] fail-open init error: ' . $e->getMessage());
    }
}

/**
 * Plugin metadata for GLPI 11 & 12.
 *
 * @return array<string, mixed>
 */
function plugin_version_siembridge(): array
{
    return [
        'name'         => 'SIEM Bridge',
        'version'      => PLUGIN_SIEMBRIDGE_VERSION,
        'author'       => '0xNath',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/0xNath/glpi-siem-bridge',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_SIEMBRIDGE_MIN_GLPI,
                'max' => PLUGIN_SIEMBRIDGE_MAX_GLPI,
            ],
            'php' => [
                'min' => '8.2',
            ],
        ],
    ];
}

/**
 * Check prerequisites before activation.
 */
function plugin_siembridge_check_prerequisites(): bool
{
    return version_compare(PHP_VERSION, '8.2.0', '>=');
}

/**
 * Check plugin configuration (always returns true for fail-open operation).
 */
function plugin_siembridge_check_config(bool $verbose = false): bool
{
    return true;
}
