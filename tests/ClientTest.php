<?php
declare(strict_types=1);

namespace PoochAuth0\Tests;

use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use PoochAuth0\Client;
use RuntimeException;

final class ClientTest extends TestCase
{
    private string $cacheDir;
    private string $cacheFile;
    private \OpenSSLAsymmetricKey $key;
    private Client $client;

    protected function setUp(): void
    {
        $this->cacheDir = sys_get_temp_dir().'/pooch-auth0-test-'.bin2hex(random_bytes(4));
        mkdir($this->cacheDir);
        $this->key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $rsa = openssl_pkey_get_details($this->key)['rsa'];
        $b64 = fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
        // Seed the signing-key cache so no request goes to Auth0.
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'k1', 'use' => 'sig', 'alg' => 'RS256', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])]]];
        $this->cacheFile = $this->cacheDir.'/pooch-auth0-jwks-'.sha1('https://tenant.example/').'.json';
        file_put_contents($this->cacheFile, json_encode($jwks));
        chmod($this->cacheFile, 0600);
        $this->client = new Client('tenant.example', 'client-1', 'secret', 'https://app.example/auth/callback', $this->cacheDir);
    }

    protected function tearDown(): void
    {
        array_map('unlink', glob($this->cacheDir.'/*') ?: []);
        rmdir($this->cacheDir);
    }

    private function token(array $overrides = []): string
    {
        $claims = array_merge([
            'iss' => 'https://tenant.example/',
            'aud' => 'client-1',
            'sub' => 'google-oauth2|123',
            'nonce' => 'n1',
            'iat' => time(),
            'exp' => time() + 300,
            'auth_time' => time(),
        ], $overrides);
        openssl_pkey_export($this->key, $pem);
        return JWT::encode(array_filter($claims, fn ($v) => $v !== null), $pem, 'RS256', 'k1');
    }

    public function testValidTokenReturnsClaims(): void
    {
        $claims = $this->client->verifyIdToken($this->token(), 'n1');
        self::assertSame('google-oauth2|123', $claims['sub']);
        self::assertSame('https://tenant.example/', $this->client->issuer());
    }

    /** @return array<string,array{0:array<string,mixed>,1:string}> */
    public static function badTokens(): array
    {
        return [
            'other issuer' => [['iss' => 'https://other.example/'], 'issuer'],
            'other audience' => [['aud' => 'client-2'], 'audience'],
            'several audiences without azp' => [['aud' => ['client-1', 'api']], 'audience'],
            'wrong nonce' => [['nonce' => 'n2'], 'nonce'],
            'no nonce' => [['nonce' => null], 'nonce'],
            'empty subject' => [['sub' => ''], 'subject'],
            'expired' => [['exp' => time() - 3600], 'verification failed'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('badTokens')]
    public function testRejectsBadTokens(array $overrides, string $message): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($message);
        $this->client->verifyIdToken($this->token($overrides), 'n1');
    }

    public function testRequiresRecentSignInWhenAsked(): void
    {
        self::assertSame('google-oauth2|123', $this->client->verifyIdToken($this->token(), 'n1', 600)['sub']);
        $this->expectExceptionMessage('sign in again');
        $this->client->verifyIdToken($this->token(['auth_time' => time() - 3600]), 'n1', 600);
    }

    public function testRejectsTokenSignedWithAnotherKey(): void
    {
        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($other, $pem);
        $forged = JWT::encode(['iss' => 'https://tenant.example/', 'aud' => 'client-1', 'sub' => 'x', 'nonce' => 'n1', 'exp' => time() + 60], $pem, 'RS256', 'k1');
        // A failed check refetches the keys from Auth0; with no server that fails too.
        $client = new Client('tenant.invalid', 'client-1', 'secret', 'https://app.example/auth/callback', $this->cacheDir);
        $this->expectException(RuntimeException::class);
        $client->verifyIdToken($forged, 'n1');
    }

    public function testIgnoresCachedKeysSomeoneElseCouldHaveWritten(): void
    {
        $read = new \ReflectionMethod(Client::class, 'cachedJwks');
        self::assertIsArray($read->invoke($this->client, $this->cacheFile));

        chmod($this->cacheFile, 0666);
        self::assertNull($read->invoke($this->client, $this->cacheFile), 'writable by others');
        chmod($this->cacheFile, 0600);

        $link = $this->cacheDir.'/link.json';
        symlink($this->cacheFile, $link);
        self::assertNull($read->invoke($this->client, $link), 'a symlink');

        $notOurs = new Client('tenant.example', 'client-1', 'secret', 'https://app.example/auth/callback', $this->cacheDir);
        (new \ReflectionProperty(Client::class, 'processUser'))->setValue($notOurs, (int) fileowner($this->cacheFile) + 1);
        self::assertNull($read->invoke($notOurs, $this->cacheFile), 'owned by another account');

        touch($this->cacheFile, time() - 7200);
        self::assertNull($read->invoke($this->client, $this->cacheFile), 'old');
        self::assertNull($read->invoke($this->client, $this->cacheDir.'/none.json'));
    }

    public function testCachingReplacesAPlantedSymlinkInsteadOfFollowingIt(): void
    {
        $victim = $this->cacheDir.'/victim.txt';
        file_put_contents($victim, 'keep me');
        unlink($this->cacheFile);
        symlink($victim, $this->cacheFile);
        (new \ReflectionMethod(Client::class, 'cacheJwks'))->invoke($this->client, $this->cacheFile, ['keys' => []]);
        self::assertSame('keep me', file_get_contents($victim));
        self::assertFalse(is_link($this->cacheFile));
        self::assertSame(['keys' => []], (new \ReflectionMethod(Client::class, 'cachedJwks'))->invoke($this->client, $this->cacheFile));
        self::assertCount(2, glob($this->cacheDir.'/*'), 'no temporary files left');
    }

    public function testLeavesTheAppsJwtLeewayAlone(): void
    {
        $saved = JWT::$leeway;
        JWT::$leeway = 5;
        try {
            $this->client->verifyIdToken($this->token(['exp' => time() - 30]), 'n1'); // within our 60 seconds
            self::assertSame(5, JWT::$leeway);
        } finally {
            JWT::$leeway = $saved;
        }
    }

    public function testAuthorizeUrlCarriesPkceStateAndNonce(): void
    {
        $flow = $this->client->beginAuthorization('google-oauth2', false, true);
        parse_str((string) parse_url($flow['url'], PHP_URL_QUERY), $q);
        self::assertStringStartsWith('https://tenant.example/authorize?', $flow['url']);
        self::assertSame('code', $q['response_type']);
        self::assertSame($flow['state'], $q['state']);
        self::assertSame($flow['nonce'], $q['nonce']);
        self::assertSame('S256', $q['code_challenge_method']);
        self::assertSame(rtrim(strtr(base64_encode(hash('sha256', $flow['verifier'], true)), '+/', '-_'), '='), $q['code_challenge']);
        self::assertSame('google-oauth2', $q['connection']);
        self::assertSame('login', $q['prompt']);
        self::assertSame('0', $q['max_age']);
        self::assertSame('https://app.example/auth/callback', $q['redirect_uri']);
    }

    public function testRefusesMissingConfiguration(): void
    {
        $this->expectException(RuntimeException::class);
        new Client('', 'id', 'secret', 'https://app.example/auth/callback', $this->cacheDir);
    }
}
