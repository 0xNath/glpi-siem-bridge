<?php

declare(strict_types=1);

use GlpiPlugin\SiemBridge\Config;
use GlpiPlugin\SiemBridge\CronFlush;

/**
 * Install plugin configuration defaults and cron task.
 */
function plugin_siembridge_install(): bool
{
    try {
        if (class_exists('Config')) {
            \Config::setConfigurationValues(Config::CONTEXT, Config::defaults());
        }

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

        return true;
    } catch (\Throwable $e) {
        error_log('[siembridge] install error: ' . $e->getMessage());
        return false;
    }
}

/**
 * Uninstall plugin configuration and cron task.
 */
function plugin_siembridge_uninstall(): bool
{
    try {
        if (class_exists('Config')) {
            $keys = array_merge(array_keys(Config::defaults()), Config::SECURED_KEYS);
            \Config::deleteConfigurationValues(Config::CONTEXT, $keys);
        }

        if (class_exists('CronTask')) {
            CronTask::unregister('siembridge');
        }

        return true;
    } catch (\Throwable $e) {
        error_log('[siembridge] uninstall error: ' . $e->getMessage());
        return false;
    }
}
