<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge;

/**
 * Unconditional zero-secret scrubber applied to every audit event before export.
 *
 * Strips or redacts any key whose name suggests credentials/secrets, and scans
 * string values for well-known secret formats (API tokens, bearer strings,
 * private keys, JWTs, cloud keys) so accidental secret material never reaches
 * a SIEM sink.
 */
final class SecretScrubber
{
    public const REDACTED = '[REDACTED]';

    /**
     * Case-insensitive substrings in field names that always trigger redaction.
     *
     * @var list<string>
     */
    private const SENSITIVE_KEY_FRAGMENTS = [
        'password',
        'passwd',
        'pwd',
        'secret',
        'token',
        'api_key',
        'apikey',
        'authorization',
        'auth_header',
        'cookie',
        'set-cookie',
        'private_key',
        'privatekey',
        'passphrase',
        'credential',
        'session_id',
        'sessionid',
        'jwt',
        'bearer',
        'plaintext',
        'decrypted',
        'cipher_key',
        'encryption_key',
        'signing_key',
        'client_secret',
        'access_key',
        'refresh_key',
        'dsn',
        'connection_string',
        'webhook_secret',
    ];

    /**
     * Regex patterns detecting secret values even under benign field names.
     *
     * @var list<string>
     */
    private const SECRET_VALUE_PATTERNS = [
        // PEM private keys
        '/-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END\s+[A-Z0-9 ]*PRIVATE KEY-----/i',
        '/-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----/i',
        // Dynatrace API tokens (dt0c01.<public>.<secret> or dt0s01...)
        '/\bdt0[a-z][0-9]{2}\.[A-Z0-9]{8,}\.[A-Z0-9]{16,}\b/',
        // Bearer / Basic / Splunk auth headers embedded in strings
        '/\b(?:Bearer|Basic|Api-Token|Splunk)\s+[A-Za-z0-9._~+\/-]{12,}=*/i',
        // GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_)
        '/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/',
        // OpenAI / Stripe / generic sk- keys
        '/\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/',
        // AWS access key IDs
        '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
        // JWTs (header.payload.signature)
        '/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/',
        // Inline URL credentials (scheme://user:pass@host)
        '/\b([a-z][a-z0-9+.-]*:\/\/)([^\/\s:@]+):([^\/\s@]+)@/i',
    ];

    /**
     * Recursively scrub an associative/list payload.
     *
     * @param array<int|string, mixed> $data
     * @param int $depth Current recursion depth
     * @return array<int|string, mixed>
     */
    public static function scrubArray(array $data, int $depth = 0): array
    {
        if ($depth > 12) {
            return ['_truncated' => 'max_depth_exceeded'];
        }

        $clean = [];
        foreach ($data as $key => $value) {
            if (is_string($key) && self::isSensitiveKey($key)) {
                $clean[$key] = self::REDACTED;
                continue;
            }

            if (is_array($value)) {
                $clean[$key] = self::scrubArray($value, $depth + 1);
            } elseif (is_string($value)) {
                $clean[$key] = self::scrubString($value);
            } elseif (is_bool($value) || is_int($value) || is_float($value) || $value === null) {
                $clean[$key] = $value;
            } elseif ($value instanceof \Stringable) {
                $clean[$key] = self::scrubString((string) $value);
            } else {
                // Never serialize arbitrary PHP objects that might contain private credentials
                $clean[$key] = '[UNSERIALIZABLE:' . get_debug_type($value) . ']';
            }
        }

        return $clean;
    }

    /**
     * Scrub a single string value for embedded secret patterns.
     */
    public static function scrubString(string $value): string
    {
        if ($value === '') {
            return '';
        }

        $result = $value;
        foreach (self::SECRET_VALUE_PATTERNS as $index => $pattern) {
            if ($index === count(self::SECRET_VALUE_PATTERNS) - 1) {
                // Preserve URL scheme and host, redact user:pass
                $replaced = preg_replace($pattern, '$1' . self::REDACTED . '@', $result);
            } else {
                $replaced = preg_replace($pattern, self::REDACTED, $result);
            }
            if (is_string($replaced)) {
                $result = $replaced;
            }
        }

        return $result;
    }

    /**
     * Check whether a field name indicates sensitive or secret content.
     */
    public static function isSensitiveKey(string $key): bool
    {
        $normalized = strtolower(trim($key));
        if ($normalized === '') {
            return false;
        }

        // Explicitly allow non-secret metadata fields like secret_id, secret_name, token_id
        if (preg_match('/(?:^|_)(?:id|uuid|count|type|scope|scopes|ttl|expires_at|revoked|fingerprint|hash_algo)$/', $normalized) === 1) {
            // Still block session_id explicitly
            if ($normalized !== 'session_id' && $normalized !== 'sessionid') {
                return false;
            }
        }

        foreach (self::SENSITIVE_KEY_FRAGMENTS as $fragment) {
            if (str_contains($normalized, $fragment)) {
                return true;
            }
        }

        return false;
    }
}
