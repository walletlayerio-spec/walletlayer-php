<?php
namespace WalletLayer;

class WalletLayer {
    public function __construct(
        private string $apiKey,
        private string $apiSecret,
        private string $baseUrl = 'https://api.walletlayer.io'
    ) {}

    public function activate(array $payload): array {
        return $this->request('/v1/plugin/activate', 'POST', array_merge([
            'platform' => 'php',
            'licensePlan' => 'free',
        ], $payload));
    }

    public function createCheckoutSession(array $payload): array {
        return $this->request('/v1/checkout-sessions', 'POST', $payload);
    }

    public function verifyPayment(string $paymentId): array {
        return $this->request('/v1/payments/' . rawurlencode($paymentId) . '/verify');
    }

    public function acknowledgeSweep(string $sweepId, array $payload): array {
        return $this->request('/v1/sweeps/' . rawurlencode($sweepId) . '/ack', 'POST', $payload);
    }

    private function request(string $path, string $method = 'GET', array $body = []): array {
        return $this->send($path, $method, $body);
    }

    private function send(string $path, string $method, array $body): array {
        $rawBody = $body ? json_encode($body, JSON_UNESCAPED_SLASHES) : '';
        $headers = ['Content-Type: application/json'];
        $timestamp = gmdate('Y-m-d\TH:i:s.v\Z');
        $nonce = bin2hex(random_bytes(16));
        $bodyHash = hash('sha256', $rawBody);
        $canonical = strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $nonce . "\n" . $bodyHash;
        $headers[] = 'X-WalletLayer-Key: ' . $this->apiKey;
        $headers[] = 'X-WalletLayer-Timestamp: ' . $timestamp;
        $headers[] = 'X-WalletLayer-Nonce: ' . $nonce;
        $headers[] = 'X-WalletLayer-Signature: ' . hash_hmac('sha256', $canonical, $this->apiSecret);
        $ch = curl_init(rtrim($this->baseUrl, '/') . $path);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => $rawBody ?: null,
        ]);
        $raw = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        $data = json_decode($raw ?: '{}', true) ?: [];
        if ($status >= 400) throw new \RuntimeException($data['error'] ?? 'WalletLayer request failed');
        return $data;
    }
}
