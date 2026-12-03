<?php

declare(strict_types=1);

namespace GlpiPlugin\SiemBridge\Sink;

use GlpiPlugin\SiemBridge\AuditEvent;
use GlpiPlugin\SiemBridge\Formatter\FormatterInterface;

/**
 * Generic fail-open HTTP(S) webhook sink for SIEM collectors
 * (Wazuh HTTP/Fluentd, Splunk HEC, Microsoft Sentinel Logs Ingestion API, etc.).
 *
 * Enforces TLS certificate verification by default (verifyTls = true).
 */
final class HttpWebhookSink implements SinkInterface
{
    /** @var callable|null */
    private $transport;

    /**
     * @param array<string, string> $extraHeaders
     * @param callable(string, array<string, string>, string, int, bool): array{status: int, body: string, error?: string}|null $transport
     */
    public function __construct(
        private readonly string $endpointUrl,
        private readonly ?string $authToken = null,
        private readonly string $authHeader = 'Authorization',
        private readonly string $authScheme = 'Bearer',
        private readonly bool $verifyTls = true,
        private readonly int $timeoutSeconds = 5,
        private readonly array $extraHeaders = [],
        ?callable $transport = null,
        private readonly bool $allowInsecureHttp = false,
    ) {
        $this->transport = $transport;
    }

    public function getName(): string
    {
        return 'http_webhook';
    }

    /**
     * @param list<AuditEvent> $events
     */
    public function sendBatch(array $events, FormatterInterface $formatter): SinkResult
    {
        if ($events === []) {
            return SinkResult::success(0, 200);
        }

        if (!$this->isValidEndpoint($this->endpointUrl)) {
            return SinkResult::failure('Invalid or insecure webhook endpoint URL', null, false);
        }

        try {
            $body = $formatter->formatBatch($events);
        } catch (\Throwable $e) {
            return SinkResult::failure('Formatting error: ' . $e->getMessage(), null, false);
        }

        $headers = array_merge([
            'Content-Type' => $formatter->getContentType(),
            'User-Agent'   => 'glpi-siem-bridge/' . (defined('PLUGIN_SIEMBRIDGE_VERSION') ? PLUGIN_SIEMBRIDGE_VERSION : '0.1.0'),
        ], $this->extraHeaders);

        if ($this->authToken !== null && $this->authToken !== '') {
            $headerValue = $this->authScheme !== ''
                ? trim($this->authScheme) . ' ' . $this->authToken
                : $this->authToken;
            $headers[$this->authHeader] = $headerValue;
        }

        try {
            $response = $this->dispatchHttp($this->endpointUrl, $headers, $body);
        } catch (\Throwable $e) {
            return SinkResult::failure('Transport exception: ' . $e->getMessage(), null, true);
        }

        $status = (int) ($response['status'] ?? 0);
        if ($status >= 200 && $status < 300) {
            return SinkResult::success(count($events), $status);
        }

        $retryable = $status === 0 || $status === 408 || $status === 429 || $status >= 500;
        $err = isset($response['error']) && $response['error'] !== ''
            ? (string) $response['error']
            : sprintf('HTTP %d from webhook sink', $status);

        return SinkResult::failure($err, $status > 0 ? $status : null, $retryable);
    }

    private function isValidEndpoint(string $url): bool
    {
        if ($url === '' || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($scheme === 'https') {
            return true;
        }
        return $this->allowInsecureHttp && $scheme === 'http';
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string, error?: string}
     */
    private function dispatchHttp(string $url, array $headers, string $body): array
    {
        if ($this->transport !== null) {
            /** @var array{status: int, body: string, error?: string} $result */
            $result = ($this->transport)($url, $headers, $body, $this->timeoutSeconds, $this->verifyTls);
            return $result;
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            if ($ch === false) {
                return ['status' => 0, 'body' => '', 'error' => 'curl_init failed'];
            }

            $curlHeaders = [];
            foreach ($headers as $k => $v) {
                $curlHeaders[] = $k . ': ' . $v;
            }

            curl_setopt_array($ch, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $body,
                CURLOPT_HTTPHEADER     => $curlHeaders,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => max(1, $this->timeoutSeconds),
                CURLOPT_TIMEOUT        => max(1, $this->timeoutSeconds),
                CURLOPT_SSL_VERIFYPEER => $this->verifyTls,
                CURLOPT_SSL_VERIFYHOST => $this->verifyTls ? 2 : 0,
                CURLOPT_FOLLOWLOCATION => false,
            ]);

            $respBody = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $curlErr = curl_error($ch);
            curl_close($ch);

            if ($respBody === false) {
                return ['status' => 0, 'body' => '', 'error' => $curlErr !== '' ? $curlErr : 'curl_exec failed'];
            }

            return ['status' => $status, 'body' => (string) $respBody];
        }

        // Fallback to PHP streams when ext-curl is unavailable
        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }

        $context = stream_context_create([
            'http' => [
                'method'        => 'POST',
                'header'        => implode("\r\n", $headerLines),
                'content'       => $body,
                'timeout'       => max(1, $this->timeoutSeconds),
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer'      => $this->verifyTls,
                'verify_peer_name' => $this->verifyTls,
            ],
        ]);

        $respBody = @file_get_contents($url, false, $context);
        $status = 0;
        if (isset($http_response_header) && is_array($http_response_header)) {
            foreach ($http_response_header as $line) {
                if (preg_match('/^HTTP\/\S+\s+(\d{3})/', $line, $m) === 1) {
                    $status = (int) $m[1];
                }
            }
        }

        if ($respBody === false) {
            return ['status' => $status, 'body' => '', 'error' => 'HTTP stream request failed'];
        }

        return ['status' => $status, 'body' => $respBody];
    }
}
