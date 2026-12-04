<?php

declare(strict_types=1);

use Glpi\Plugin\Hooks;
use GlpiPlugin\SiemBridge\Config;

define('PLUGIN_SIEMBRIDGE_VERSION', '0.2.0');
define('PLUGIN_SIEMBRIDGE_MIN_GLPI', '11.0.0');
define('PLUGIN_SIEMBRIDGE_MAX_GLPI', '12.99.99');

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\SiemBridge\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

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
        if (!class_exists(Hooks::class) || defined(Hooks::class . '::CSRF_COMPLIANT')) {
            $PLUGIN_HOOKS['csrf_compliant']['siembridge'] = true;
        }

        $securedHook = class_exists(Hooks::class) ? Hooks::SECURED_CONFIGS : 'secured_configs';
        $PLUGIN_HOOKS[$securedHook]['siembridge'] = Config::SECURED_KEYS;

        $configPageHook = (class_exists(Hooks::class) && defined(Hooks::class . '::CONFIG_PAGE'))
            ? Hooks::CONFIG_PAGE
            : 'config_page';
        $PLUGIN_HOOKS[$configPageHook]['siembridge'] = 'front/config.form.php';

        $cssHook = (class_exists(Hooks::class) && defined(Hooks::class . '::ADD_CSS'))
            ? Hooks::ADD_CSS
            : 'add_css';
        $PLUGIN_HOOKS[$cssHook]['siembridge'] = ['css/siembridge.css'];

        $jsHook = (class_exists(Hooks::class) && defined(Hooks::class . '::ADD_JAVASCRIPT'))
            ? Hooks::ADD_JAVASCRIPT
            : 'add_javascript';
        $PLUGIN_HOOKS[$jsHook]['siembridge'] = ['js/siembridge.js'];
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
