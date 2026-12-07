<?php
declare(strict_types=1);

namespace PoochAuth0\Tests;

use MysqliDb;
use PHPUnit\Framework\TestCase;
use PoochAuth0\AlreadyLinked;
use PoochAuth0\Identities;
use Throwable;

/** Runs against MySQL (database DB_TEST_DATABASE, default pooch_auth0_test). Skipped without a server. */
final class IdentitiesTest extends TestCase
{
    private MysqliDb $db;
    private Identities $identities;
    private int $created = 0;

    protected function setUp(): void
    {
        $env = fn (string $k, string $d): string => (string) (getenv($k) ?: $d);
        $name = $env('DB_TEST_DATABASE', 'pooch_auth0_test');
        try {
            mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
            $server = new \mysqli($env('DB_HOST', '127.0.0.1'), $env('DB_USERNAME', 'root'), $env('DB_PASSWORD', ''), '', (int) $env('DB_PORT', '3306'));
            $server->query("CREATE DATABASE IF NOT EXISTS `{$name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $server->close();
        } catch (Throwable $e) {
            self::markTestSkipped('MySQL not available: '.$e->getMessage());
        }
        $this->db = new MysqliDb($env('DB_HOST', '127.0.0.1'), $env('DB_USERNAME', 'root'), $env('DB_PASSWORD', ''), $name, (int) $env('DB_PORT', '3306'));
        $this->db->rawQuery('DROP TABLE IF EXISTS members_identities');
        $this->db->rawQuery('DROP TABLE IF EXISTS members');
        $this->db->rawQuery('CREATE TABLE members (id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, name VARCHAR(190) NULL) ENGINE=InnoDB');
        $migration = (string) file_get_contents(dirname(__DIR__).'/setup/20260101000000_create_auth0_identities.php');
        preg_match('/CREATE TABLE .*?COLLATE=utf8mb4_unicode_ci/s', $migration, $m);
        $sql = str_replace(['auth0_identities', 'user_id', 'users (id)'], ['members_identities', 'member_id', 'members (id)'], $m[0]);
        $this->db->rawQuery($sql);
        $this->identities = new Identities($this->db, 'members_identities', 'member_id');
    }

    private function create(): callable
    {
        return function (array $claims): int {
            $this->created++;
            return (int) $this->db->insert('members', ['name' => $claims['name'] ?? null]);
        };
    }

    public function testIdentityIsIssuerAndSubjectNotEmail(): void
    {
        $issuer = 'https://tenant.example/';
        $google = $this->identities->signIn(['sub' => 'google-oauth2|111', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $again = $this->identities->signIn(['sub' => 'google-oauth2|111', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        self::assertSame($google, $again);
        self::assertSame(1, $this->created);

        // Same email through a different identity is a different user.
        $password = $this->identities->signIn(['sub' => 'auth0|222', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        self::assertNotSame($google, $password);

        // Same subject from another tenant is a different user.
        self::assertNotSame($google, $this->identities->signIn(['sub' => 'google-oauth2|111'], 'https://other.example/', $this->create()));

        $rows = $this->identities->forUser($google);
        self::assertCount(1, $rows);
        self::assertSame('google', $rows[0]['provider']);
        self::assertSame('pat@example.test', $rows[0]['email']);
    }

    public function testLinkingRefusesAnotherUsersIdentity(): void
    {
        $issuer = 'https://tenant.example/';
        $a = $this->identities->signIn(['sub' => 'google-oauth2|1'], $issuer, $this->create());
        $b = $this->identities->signIn(['sub' => 'auth0|2'], $issuer, $this->create());

        $this->identities->link($a, ['sub' => 'auth0|3'], $issuer);
        $this->identities->link($a, ['sub' => 'auth0|3'], $issuer); // already theirs: no-op
        self::assertSame($a, $this->identities->signIn(['sub' => 'auth0|3'], $issuer, $this->create()));
        self::assertCount(2, $this->identities->forUser($a));

        $this->expectException(AlreadyLinked::class);
        $this->identities->link($a, ['sub' => 'auth0|2'], $issuer);
    }

    public function testFailedUserCreationRecordsNoIdentity(): void
    {
        try {
            $this->identities->signIn(['sub' => 'google-oauth2|9'], 'https://tenant.example/', function (): int {
                throw new \RuntimeException('users table is down');
            });
            self::fail('expected an exception');
        } catch (\RuntimeException $e) {
            self::assertSame('users table is down', $e->getMessage());
        }
        self::assertSame(0, (int) $this->db->rawQueryOne('SELECT COUNT(*) AS n FROM members_identities')['n']);
    }
}
