<?php
declare(strict_types=1);

namespace PoochAuth0\Tests;

use MysqliDb;
use PHPUnit\Framework\TestCase;
use PoochAuth0\AlreadyLinked;
use PoochAuth0\Auth0Actions;
use PoochAuth0\Identities;
use RuntimeException;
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

    public function testSubjectsMatchExactly(): void
    {
        $issuer = 'https://tenant.example/';
        $subjects = ['auth0|Same', 'auth0|same', 'auth0|Sáme', 'auth0|'.str_repeat('x', 190).'1', 'auth0|'.str_repeat('x', 190).'2'];
        $users = [];
        foreach ($subjects as $subject) {
            self::assertNull($this->identities->userFor(['sub' => $subject], $issuer), $subject);
            $users[$subject] = $this->identities->signIn(['sub' => $subject], $issuer, $this->create());
        }
        self::assertCount(count($subjects), array_unique($users));
        foreach ($users as $subject => $user) {
            self::assertSame($user, $this->identities->signIn(['sub' => $subject], $issuer, $this->create()), $subject);
        }
        self::assertNull($this->identities->userFor(['sub' => 'auth0|Same'], 'https://TENANT.example/'));
    }

    public function testWithoutTheUpgradeAnInexactMatchIsRefused(): void
    {
        $this->useOldColumns();
        $issuer = 'https://tenant.example/';
        $user = $this->identities->signIn(['sub' => 'auth0|Same'], $issuer, $this->create());
        self::assertSame($user, $this->identities->signIn(['sub' => 'auth0|Same'], $issuer, $this->create()));
        self::assertNull($this->identities->userFor(['sub' => 'auth0|same'], $issuer));
        foreach ([
            fn () => $this->identities->signIn(['sub' => 'auth0|same'], $issuer, $this->create()),
            fn () => $this->identities->link($user, ['sub' => 'auth0|same'], $issuer),
        ] as $attempt) {
            try {
                $attempt();
                self::fail('expected the old unique index to refuse it');
            } catch (\mysqli_sql_exception $e) {
                self::assertStringContainsString('Duplicate entry', $e->getMessage());
            }
        }
        self::assertSame(1, (int) $this->db->rawQueryOne('SELECT COUNT(*) AS n FROM members')['n'], 'the failed sign-in left no user behind');
    }

    public function testUpgradeMigrationKeepsIdentitiesAndMakesThemExact(): void
    {
        $this->useOldColumns();
        $issuer = 'https://tenant.example/';
        $user = $this->identities->signIn(['sub' => 'auth0|Same'], $issuer, $this->create());

        $migration = (string) file_get_contents(dirname(__DIR__).'/setup/20261214000000_match_auth0_identities_exactly.php');
        self::assertSame(1, preg_match('/function up\(\).*?execute\("(.*?)"\)/s', $migration, $m));
        $sql = str_replace('ALTER TABLE auth0_identities', 'ALTER TABLE members_identities', $m[1]);
        $this->db->rawQuery($sql);
        $this->db->rawQuery($sql); // harmless on a table that already has it

        self::assertSame($user, $this->identities->userFor(['sub' => 'auth0|Same'], $issuer));
        self::assertNotSame($user, $this->identities->signIn(['sub' => 'auth0|same'], $issuer, $this->create()));
    }

    /** The issuer and subject columns as the first release's migration made them. */
    private function useOldColumns(): void
    {
        $this->db->rawQuery('ALTER TABLE members_identities
            DROP INDEX members_identities_issuer_subject,
            MODIFY issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
            MODIFY subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
            ADD UNIQUE KEY auth0_identities_issuer_subject (issuer(191), subject(191))');
    }

    public function testStartWithoutConfigurationGoesToSignIn(): void
    {
        foreach ([[], ['domain' => 'tenant.example', 'client_id' => false, 'client_secret' => false]] as $auth0) {
            $_SESSION = [];
            $c = $this->controller();
            $c->config['auth0'] = $auth0 + $c->config['auth0'];
            $this->step(fn () => $c->start());
            self::assertSame('/login', $c->redirectedTo);
            self::assertArrayNotHasKey('auth0_pending', $_SESSION);
            $c = $this->controller();
            $c->config['auth0'] = $auth0 + $c->config['auth0'];
            $c->login();
            self::assertFalse($c->values['configured']);
        }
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

    public function testLookupsForConnecting(): void
    {
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $this->identities->signIn(['sub' => 'auth0|2', 'email' => 'sam@example.test', 'email_verified' => false], $issuer, $this->create());
        $this->identities->signIn(['sub' => 'google-oauth2|3', 'email' => 'pat@example.test', 'email_verified' => true], 'https://old.example/', $this->create());

        self::assertSame($pat, $this->identities->userFor(['sub' => 'google-oauth2|1'], $issuer));
        self::assertNull($this->identities->userFor(['sub' => 'google-oauth2|1'], 'https://elsewhere.example/'));
        self::assertNull($this->identities->userFor(['sub' => 'auth0|new'], $issuer));

        self::assertSame([$pat], $this->identities->usersWithVerifiedEmail('PAT@example.test', $issuer));
        self::assertSame([], $this->identities->usersWithVerifiedEmail('sam@example.test', $issuer), 'unverified emails never match');
        self::assertSame([], $this->identities->usersWithVerifiedEmail('', $issuer));
    }

    /** A controller using the actions, with sign-in, redirects and POST checks recorded instead of performed. */
    private function controller(bool $strict = false): object
    {
        $db = $this->db;
        $c = new class($db) {
            use Auth0Actions;
            public array $config = ['address' => 'https://app.example', 'auth0' => ['identities_table' => 'members_identities', 'user_column' => 'member_id', 'session_key' => 'member_id']];
            public mixed $values = [];
            public ?string $redirectedTo = null;
            public ?int $signedInAs = null;
            public function __construct(public MysqliDb $db) {}
            protected function auth0CreateUser(array $claims): int { return (int) $this->db->insert('members', ['name' => $claims['name'] ?? null]); }
            public function redirect($url, $allowExternal = false): void { $this->redirectedTo = $url; throw new RuntimeException('redirected'); }
            private function auth0CompleteSignIn(int $userId, array $claims): void { $this->signedInAs = $userId; throw new RuntimeException('signed in'); }
            private function auth0RequirePost(): void {}
            public function finishConfirm(array $claims, string $issuer): void { $this->auth0FinishConfirm(Identities::fromSettings($this->db, $this->auth0Settings()), $claims, $issuer); }
            public function signInOrOffer(array $claims, string $issuer): void { $this->auth0SignInOrOffer(Identities::fromSettings($this->db, $this->auth0Settings()), $claims, $issuer); }
            public function emailBelongsToAnotherUser(array $claims, string $issuer, int $userId): bool { return $this->auth0EmailBelongsToAnotherUser(Identities::fromSettings($this->db, $this->auth0Settings()), $claims, $issuer, $userId); }
        };
        $c->config['auth0']['one_account_per_email'] = $strict;
        return $c;
    }

    private function step(callable $step): void
    {
        try {
            $step();
            self::fail('expected a redirect or sign-in');
        } catch (RuntimeException $e) {
            self::assertContains($e->getMessage(), ['redirected', 'signed in']);
        }
    }

    private function offer(array $claims, array $users, string $issuer = 'https://tenant.example/', int $ttl = 900): void
    {
        $_SESSION['auth0_connect'] = ['claims' => $claims, 'issuer' => $issuer, 'users' => $users, 'expires' => time() + $ttl];
    }

    public function testConnectPageOffersTheExistingAccountsMethods(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $this->offer(['sub' => 'auth0|new', 'email' => 'pat@example.test', 'email_verified' => true], [$pat]);

        $c = $this->controller();
        $c->connect();
        self::assertSame('pat@example.test', $c->values['email']);
        self::assertSame('email', $c->values['provider']);
        self::assertSame(['google-oauth2'], $c->values['connections']);
    }

    public function testConfirmingWithTheExistingMethodConnectsAndSignsIn(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $this->offer(['sub' => 'auth0|new', 'email' => 'pat@example.test', 'email_verified' => true], [$pat]);
        $created = $this->created;

        $c = $this->controller();
        $this->step(fn () => $c->finishConfirm(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer));
        self::assertSame($pat, $c->signedInAs);
        self::assertSame($pat, $this->identities->userFor(['sub' => 'auth0|new'], $issuer));
        self::assertSame($created, $this->created, 'no new account');
        self::assertArrayNotHasKey('auth0_connect', $_SESSION);
    }

    public function testConfirmingWithSomeoneElsesSignInConnectsNothing(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $this->identities->signIn(['sub' => 'google-oauth2|2', 'email' => 'mallory@example.test', 'email_verified' => true], $issuer, $this->create());
        $this->offer(['sub' => 'auth0|new', 'email' => 'pat@example.test', 'email_verified' => true], [$pat]);

        foreach ([['google-oauth2|2', $issuer], ['google-oauth2|never-seen', $issuer], ['google-oauth2|1', 'https://other.example/']] as [$sub, $iss]) {
            $c = $this->controller();
            $this->step(fn () => $c->finishConfirm(['sub' => $sub], $iss));
            self::assertNull($c->signedInAs, $sub);
            self::assertSame('/auth/connect', $c->redirectedTo);
            self::assertNull($this->identities->userFor(['sub' => 'auth0|new'], $issuer));
        }
        self::assertArrayHasKey('auth0_connect', $_SESSION, 'they can still choose another option');
    }

    public function testExpiredOfferGoesBackToSignIn(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1'], $issuer, $this->create());
        $this->offer(['sub' => 'auth0|new'], [$pat], $issuer, -1);

        $c = $this->controller();
        $this->step(fn () => $c->finishConfirm(['sub' => 'google-oauth2|1'], $issuer));
        self::assertNull($c->signedInAs);
        self::assertSame('/login', $c->redirectedTo);
        self::assertNull($this->identities->userFor(['sub' => 'auth0|new'], $issuer));
    }

    public function testSeparateCreatesANewAccount(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1'], $issuer, $this->create());
        $this->offer(['sub' => 'auth0|new', 'name' => 'Pat'], [$pat]);

        $c = $this->controller();
        $this->step(fn () => $c->separate());
        self::assertNotNull($c->signedInAs);
        self::assertNotSame($pat, $c->signedInAs);
        self::assertSame($c->signedInAs, $this->identities->userFor(['sub' => 'auth0|new'], $issuer));
        self::assertArrayNotHasKey('auth0_connect', $_SESSION);
    }

    public function testDefaultModeOffersAndAllowsASeparateAccount(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());

        $c = $this->controller();
        $this->step(fn () => $c->signInOrOffer(['sub' => 'auth0|new', 'email' => 'pat@example.test', 'email_verified' => true], $issuer));
        self::assertSame('/auth/connect', $c->redirectedTo);
        self::assertSame([$pat], $_SESSION['auth0_connect']['users']);
        self::assertTrue($_SESSION['auth0_connect']['separate']);

        // Unverified: no offer, a new account as before.
        $_SESSION = [];
        $c = $this->controller();
        $this->step(fn () => $c->signInOrOffer(['sub' => 'auth0|unverified', 'email' => 'pat@example.test', 'email_verified' => false], $issuer));
        self::assertNotNull($c->signedInAs);
        self::assertNotSame($pat, $c->signedInAs);
    }

    public function testStrictModeNeverCreatesASecondAccountForAnEmail(): void
    {
        $_SESSION = [];
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $created = $this->created;

        // A matching verified email must connect: no separate account.
        $c = $this->controller(true);
        $this->step(fn () => $c->signInOrOffer(['sub' => 'auth0|new', 'email' => 'PAT@example.test', 'email_verified' => true], $issuer));
        self::assertSame('/auth/connect', $c->redirectedTo);
        self::assertFalse($_SESSION['auth0_connect']['separate']);
        $c = $this->controller(true);
        $c->connect();
        self::assertFalse($c->values['allow_separate']);
        $this->step(fn () => $c->separate());
        self::assertNull($c->signedInAs);
        self::assertSame('/auth/connect', $c->redirectedTo);
        self::assertNull($this->identities->userFor(['sub' => 'auth0|new'], $issuer));

        // An unverified email can't open an account at all.
        $_SESSION = [];
        $c = $this->controller(true);
        $this->step(fn () => $c->signInOrOffer(['sub' => 'auth0|unverified', 'email' => 'someone@example.test', 'email_verified' => false], $issuer));
        self::assertNull($c->signedInAs);
        self::assertSame('/login', $c->redirectedTo);
        self::assertNull($this->identities->userFor(['sub' => 'auth0|unverified'], $issuer));
        self::assertSame($created, $this->created);

        // A new, unused verified email still opens an account; a known sign-in still signs in.
        $c = $this->controller(true);
        $this->step(fn () => $c->signInOrOffer(['sub' => 'auth0|sam', 'email' => 'sam@example.test', 'email_verified' => true], $issuer));
        self::assertNotNull($c->signedInAs);
        $c = $this->controller(true);
        $this->step(fn () => $c->signInOrOffer(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer));
        self::assertSame($pat, $c->signedInAs);
    }

    public function testStrictModeRefusesLinkingAnotherAccountsEmail(): void
    {
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $sam = $this->identities->signIn(['sub' => 'google-oauth2|2', 'email' => 'sam@example.test', 'email_verified' => true], $issuer, $this->create());
        $c = $this->controller(true);
        self::assertTrue($c->emailBelongsToAnotherUser(['sub' => 'auth0|x', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $sam));
        self::assertFalse($c->emailBelongsToAnotherUser(['sub' => 'auth0|x', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $pat), 'their own email');
        self::assertFalse($c->emailBelongsToAnotherUser(['sub' => 'auth0|x', 'email' => 'new@example.test', 'email_verified' => true], $issuer, $sam));
        self::assertFalse($c->emailBelongsToAnotherUser(['sub' => 'auth0|x', 'email' => 'pat@example.test', 'email_verified' => true], 'https://other.example/', $sam));
    }

    public function testStartLinkTokens(): void
    {
        $_SESSION = ['pooch_csrf_token' => str_repeat('a', 64)];
        $token = \PoochAuth0\StartLinks::tokenFor(str_repeat('a', 64));
        self::assertNotSame(str_repeat('a', 64), $token, 'the CSRF token itself stays out of URLs');
        self::assertTrue(\PoochAuth0\StartLinks::isValid($token));
        self::assertFalse(\PoochAuth0\StartLinks::isValid(\PoochAuth0\StartLinks::tokenFor(str_repeat('b', 64))));
        self::assertFalse(\PoochAuth0\StartLinks::isValid(null));
        self::assertFalse(\PoochAuth0\StartLinks::isValid(['x']));
        $_SESSION = [];
        self::assertFalse(\PoochAuth0\StartLinks::isValid(\PoochAuth0\StartLinks::tokenFor('')));
    }

    public function testConfirmLinkWithoutAValidTokenStartsNothing(): void
    {
        $issuer = 'https://tenant.example/';
        $pat = $this->identities->signIn(['sub' => 'google-oauth2|1', 'email' => 'pat@example.test', 'email_verified' => true], $issuer, $this->create());
        $_SESSION = ['pooch_csrf_token' => str_repeat('a', 64), 'auth0_connect' => ['claims' => ['sub' => 'auth0|new', 'email' => 'pat@example.test', 'email_verified' => true], 'issuer' => $issuer, 'users' => [$pat], 'separate' => false, 'expires' => time() + 900]];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_GET = ['connection' => 'google-oauth2', 'token' => 'forged'];
        $c = $this->controller(true);
        $this->step(fn () => $c->confirm());
        self::assertSame('/auth/connect', $c->redirectedTo);
        self::assertArrayNotHasKey('auth0_pending', $_SESSION);
        $_GET = [];
    }
}
