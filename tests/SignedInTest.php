<?php
declare(strict_types=1);

namespace PoochAuth0\Tests;

use PHPUnit\Framework\TestCase;
use PoochAuth0\SignedIn;
use RuntimeException;

final class SignedInTest extends TestCase
{
    private object $controller;

    protected function setUp(): void
    {
        $_SESSION = [];
        $this->controller = new class {
            use SignedIn { auth0UserId as public; requireSignIn as public; auth0ForgetUser as public; }
            public array $config = ['address' => 'https://app.example', 'auth0' => ['session_key' => 'member_id', 'login_path' => '/sign-in']];
            public ?string $redirectedTo = null;
            public function redirect($url, $allowExternal = false): void
            {
                $this->redirectedTo = $url;
                throw new RuntimeException('redirected');
            }
        };
    }

    public function testSignedInUser(): void
    {
        $_SESSION['member_id'] = '42';
        self::assertSame(42, $this->controller->auth0UserId());
        self::assertSame(42, $this->controller->requireSignIn());
        $this->controller->auth0ForgetUser();
        self::assertNull($this->controller->auth0UserId());
    }

    public function testJunkInTheSessionIsNobody(): void
    {
        foreach ([null, '', '0', '-3', 'abc', [1]] as $junk) {
            $_SESSION['member_id'] = $junk;
            self::assertNull($this->controller->auth0UserId(), var_export($junk, true));
        }
    }

    public function testSignedOutVisitorGoesToSignInAndComesBack(): void
    {
        $_SERVER['REQUEST_URI'] = '/library/x?y=1';
        try {
            $this->controller->requireSignIn();
            self::fail('expected a redirect');
        } catch (RuntimeException) {
        }
        self::assertSame('/sign-in', $this->controller->redirectedTo);
        self::assertSame('/library/x?y=1', $_SESSION['auth0_return_to']);
    }

    public function testReturnPathLeavesOutTheAppsFolder(): void
    {
        global $config;
        $saved = $config;
        $config = ['controller_indent' => 'portal'];
        $_SERVER['REQUEST_URI'] = '/portal/library/x?y=1';
        try {
            $this->controller->requireSignIn();
        } catch (RuntimeException) {
        } finally {
            $config = $saved;
        }
        self::assertSame('/library/x?y=1', $_SESSION['auth0_return_to']);
    }

    public function testExplicitReturnPathWins(): void
    {
        $_SERVER['REQUEST_URI'] = '/auth/link';
        try {
            $this->controller->requireSignIn('/account');
        } catch (RuntimeException) {
        }
        self::assertSame('/account', $_SESSION['auth0_return_to']);
    }
}
