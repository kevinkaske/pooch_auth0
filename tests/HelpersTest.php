<?php
declare(strict_types=1);

namespace PoochAuth0\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use PoochAuth0\Connections;
use PoochAuth0\ReturnPath;
use PoochAuth0\Settings;

final class HelpersTest extends TestCase
{
    public function testReturnPathsStayOnSite(): void
    {
        self::assertSame('/products/x?y=1', ReturnPath::safe('/products/x?y=1'));
        foreach (['https://evil.test/', '//evil.test', '/\\evil.test', "/a\r\nLocation: x", "/a\x7f", '', 'products', null] as $bad) {
            self::assertSame('/library', ReturnPath::safe($bad, '/library'), var_export($bad, true));
        }
    }

    public function testRememberAndTake(): void
    {
        $_SESSION = [];
        ReturnPath::remember('/library/x');
        self::assertSame('/library/x', ReturnPath::take('/'));
        self::assertSame('/', ReturnPath::take('/'), 'taken once');
        ReturnPath::remember('https://evil.test/');
        self::assertSame('/', ReturnPath::take('/'));
    }

    public function testProviders(): void
    {
        self::assertSame('google', Connections::provider('google-oauth2|123'));
        self::assertSame('email', Connections::provider('auth0|abc'));
        self::assertSame('dev', Connections::provider('dev|someone'));
        self::assertSame('unknown', Connections::provider('no-pipe'));
        self::assertSame('email', Connections::connectionProvider('Username-Password-Authentication'));
        self::assertSame('Continue with Google', Connections::connectionLabel('google-oauth2'));
        self::assertSame(['Username-Password-Authentication', 'apple'],
            Connections::linkable(['google-oauth2', 'Username-Password-Authentication', 'apple'], [['provider' => 'google']]));
    }

    public function testSettings(): void
    {
        $s = Settings::fromConfig(['address' => 'https://app.example/', 'env' => 'prod', 'auth0' => ['domain' => 'd', 'client_id' => 'c', 'client_secret' => 's', 'dev_login' => true]]);
        self::assertTrue($s['configured']);
        self::assertFalse($s['dev_login'], 'dev login only in dev');
        self::assertSame('https://app.example', $s['address']);
        self::assertSame('auth0_identities', $s['identities_table']);
        self::assertSame('https://app.example/portal', Settings::fromConfig(['address' => 'https://app.example', 'controller_indent' => '/portal/'])['address']);
        self::assertSame('https://app.example/a/b', Settings::fromConfig(['address' => 'https://app.example', 'controller_indent' => true, 'controller_indent_directory' => 'a/b'])['address']);
        self::assertSame('https://app.example', Settings::fromConfig(['address' => 'https://app.example', 'controller_indent' => false, 'controller_indent_directory' => 'x'])['address']);
        self::assertTrue(Settings::fromConfig(['env' => 'dev', 'auth0' => ['dev_login' => true]])['dev_login']);
        self::assertFalse(Settings::fromConfig([])['configured']);
        // getenv() gives false for a variable that isn't set.
        $missing = Settings::fromConfig(['auth0' => ['domain' => 'd', 'client_id' => false, 'client_secret' => false]]);
        self::assertFalse($missing['configured']);
        self::assertSame('', $missing['client_id']);
        self::assertSame('', $missing['client_secret']);
        self::assertSame('/', Settings::fromConfig(['auth0' => ['after_sign_in' => 'https://evil.test']])['after_sign_in']);

        $this->expectException(InvalidArgumentException::class);
        Settings::fromConfig(['auth0' => ['identities_table' => 'x; DROP TABLE users']]);
    }
}
