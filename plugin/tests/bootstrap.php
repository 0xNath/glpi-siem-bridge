<?php

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\SiemBridge\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . '/../src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

final class TestRunner
{
    private int $passed = 0;
    private int $failed = 0;

    public function assertTrue(bool $cond, string $message): void
    {
        if ($cond) {
            $this->passed++;
            return;
        }
        $this->failed++;
        fwrite(STDERR, "FAIL: {$message}\n");
    }

    public function assertSame(mixed $expected, mixed $actual, string $message): void
    {
        if ($expected === $actual) {
            $this->passed++;
            return;
        }
        $this->failed++;
        fwrite(
            STDERR,
            sprintf(
                "FAIL: %s\n  expected: %s\n  actual:   %s\n",
                $message,
                var_export($expected, true),
                var_export($actual, true)
            )
        );
    }

    public function assertContains(string $needle, string $haystack, string $message): void
    {
        $this->assertTrue(str_contains($haystack, $needle), "{$message} (missing '{$needle}')");
    }

    public function assertNotContains(string $needle, string $haystack, string $message): void
    {
        $this->assertTrue(!str_contains($haystack, $needle), "{$message} (unexpectedly contained '{$needle}')");
    }

    public function finish(string $suiteName): void
    {
        if ($this->failed > 0) {
            fwrite(STDERR, sprintf("[%s] %d passed, %d failed\n", $suiteName, $this->passed, $this->failed));
            exit(1);
        }
        echo sprintf("[%s] OK (%d assertions)\n", $suiteName, $this->passed);
    }
}
