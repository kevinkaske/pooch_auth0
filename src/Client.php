<?php
declare(strict_types=1);

namespace PoochAuth0;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use RuntimeException;
use Throwable;

/**
 * OpenID Connect Authorization Code flow with PKCE against Auth0's hosted sign-in.
 * Auth0 runs the sign-in pages, social connections, password resets and email
 * verification. The app only receives a verified ID token.
 */
final class Client
{
    private string $issuer;

    public function __construct(
        private string $domain,
        private string $clientId,
        private string $clientSecret,
        private string $redirectUri,
        private string $cacheDir,
    ) {
        if ($domain === '' || $clientId === '' || $clientSecret === '') {
            throw new RuntimeException('Auth0 is not configured: set domain, client_id and client_secret in $config[\'auth0\'].');
        }
        $this->issuer = 'https://'.rtrim($domain, '/').'/';
    }

    public static function fromSettings(array $settings): self
    {
        return new self($settings['domain'], $settings['client_id'], $settings['client_secret'],
            $settings['address'].$settings['callback_path'], $settings['cache_dir']);
    }

    /**
     * Build the authorize URL and the values that must be kept in the session until the
     * callback: state (CSRF), nonce (token replay) and the PKCE verifier.
     *
     * @return array{url:string, state:string, nonce:string, verifier:string}
     */
    public function beginAuthorization(?string $connection = null, bool $signup = false, bool $forceLogin = false): array
    {
        $state = self::random();
        $nonce = self::random();
        $verifier = self::random(48);
        $params = [
            'response_type' => 'code',
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid profile email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ];
        if ($connection !== null && $connection !== '') {
            $params['connection'] = $connection;
        }
        if ($signup) {
            $params['screen_hint'] = 'signup';
        }
        if ($forceLogin) {
            // Linking: the person must actively authenticate to the second account.
            $params['prompt'] = 'login';
            $params['max_age'] = '0';
        }
        return [
            'url' => $this->issuer.'authorize?'.http_build_query($params, '', '&', PHP_QUERY_RFC3986),
            'state' => $state,
            'nonce' => $nonce,
            'verifier' => $verifier,
        ];
    }

    /**
     * Exchange the code and verify the ID token. Returns the verified claims.
     *
     * @return array<string,mixed>
     */
    public function completeAuthorization(string $code, string $verifier, string $nonce, ?int $maxAuthAge = null): array
    {
        $response = $this->post($this->issuer.'oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'code' => $code,
            'code_verifier' => $verifier,
            'redirect_uri' => $this->redirectUri,
        ]);
        if (empty($response['id_token']) || !is_string($response['id_token'])) {
            throw new RuntimeException('Sign-in did not return an ID token.');
        }
        return $this->verifyIdToken($response['id_token'], $nonce, $maxAuthAge);
    }

    /**
     * Check the RS256 signature against Auth0's published keys, then the issuer, audience,
     * nonce, subject and (when $maxAuthAge is given) how recently the person signed in.
     *
     * @return array<string,mixed>
     */
    public function verifyIdToken(string $idToken, string $expectedNonce, ?int $maxAuthAge = null): array
    {
        JWT::$leeway = 60;
        $claims = null;
        foreach ([false, true] as $refresh) {
            try {
                $claims = (array) JWT::decode($idToken, JWK::parseKeySet($this->jwks($refresh), 'RS256'));
                break;
            } catch (Throwable $e) {
                // An unknown kid may mean Auth0 rotated keys: refetch once.
                if ($refresh) {
                    throw new RuntimeException('ID token verification failed: '.$e->getMessage(), 0, $e);
                }
            }
        }
        $aud = (array) ($claims['aud'] ?? []);
        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new RuntimeException('ID token issuer mismatch.');
        }
        if (!in_array($this->clientId, $aud, true) || (count($aud) > 1 && ($claims['azp'] ?? null) !== $this->clientId)) {
            throw new RuntimeException('ID token audience mismatch.');
        }
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($expectedNonce, $claims['nonce'])) {
            throw new RuntimeException('ID token nonce mismatch.');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new RuntimeException('ID token has no subject.');
        }
        if ($maxAuthAge !== null && (!isset($claims['auth_time']) || (int) $claims['auth_time'] < time() - $maxAuthAge - 60)) {
            throw new RuntimeException('Please sign in again to confirm this account.');
        }
        return $claims;
    }

    public function issuer(): string
    {
        return $this->issuer;
    }

    public function logoutUrl(string $returnTo): string
    {
        return $this->issuer.'v2/logout?'.http_build_query(['client_id' => $this->clientId, 'returnTo' => $returnTo]);
    }

    private function jwks(bool $refresh): array
    {
        $file = rtrim($this->cacheDir, '/').'/pooch-auth0-jwks-'.sha1($this->issuer).'.json';
        if (!$refresh && is_file($file) && filemtime($file) > time() - 3600) {
            $cached = json_decode((string) file_get_contents($file), true);
            if (is_array($cached)) {
                return $cached;
            }
        }
        $jwks = $this->get($this->issuer.'.well-known/jwks.json');
        if (!isset($jwks['keys'])) {
            throw new RuntimeException('Could not load signing keys.');
        }
        @file_put_contents($file, json_encode($jwks), LOCK_EX);
        return $jwks;
    }

    private function post(string $url, array $form): array
    {
        return $this->request($url, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($form)]);
    }

    private function get(string $url): array
    {
        return $this->request($url, []);
    }

    private function request(string $url, array $options): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, $options + [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($body === false || $status < 200 || $status >= 300) {
            throw new RuntimeException("Identity provider request failed (HTTP {$status}).");
        }
        $data = json_decode((string) $body, true);
        if (!is_array($data)) {
            throw new RuntimeException('Identity provider returned invalid JSON.');
        }
        return $data;
    }

    private static function random(int $bytes = 32): string
    {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }
}
