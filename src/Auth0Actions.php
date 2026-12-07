<?php
declare(strict_types=1);

namespace PoochAuth0;

use RuntimeException;
use Throwable;

/**
 * Sign-in actions for a Pooch controller. Use it in your app's controllers/auth_controller.php:
 *
 *   class AuthController extends ApplicationController{
 *       use PoochAuth0\Auth0Actions;
 *
 *       protected function auth0CreateUser(array $claims): int {
 *           return $this->db->insert('users', ['name' => $claims['name'] ?? null, 'created_at' => gmdate('Y-m-d H:i:s')]);
 *       }
 *   }
 *
 * Routes: /auth/login (show views/auth/login.php), /auth/start, /auth/callback, and the
 * POST-only /auth/link, /auth/logout and /auth/dev. Pooch routes the trait's public methods
 * like any action; every helper here is private or protected so it can't be reached by URL.
 * Override an action by declaring it in your controller (alias the trait's version, e.g.
 * `use Auth0Actions { login as protected auth0Login; }`, to call it from yours).
 */
trait Auth0Actions
{
	/**
	 * Create a user for an identity that has never signed in before and return its id.
	 * Runs inside the transaction that records the identity. $claims are the verified
	 * ID token claims (sub, name, email, email_verified, ...). Never look up an existing
	 * user by email here: a matching email is not proof that it's the same person.
	 */
	abstract protected function auth0CreateUser(array $claims): int;

	/** Called after every sign-in, once the session holds the user. Override to refresh a profile, clear other session state, etc. */
	protected function auth0SignedIn(int $userId, array $claims): void
	{
	}

	/** GET /auth/login[?return=/path]: the sign-in page (your views/auth/login.php). */
	public function login()
	{
		$settings = $this->auth0Settings();
		if (isset($_GET['return'])) {
			ReturnPath::remember((string) $_GET['return']);
		}
		if ($this->auth0UserId() !== null) {
			$this->redirect(ReturnPath::take($settings['after_sign_in']));
		}
		$this->values = array_merge((array) $this->values, [
			'connections' => $settings['connections'],
			'dev_login' => $settings['dev_login'],
			'configured' => $settings['configured'],
		]);
	}

	/** GET /auth/start?connection=google-oauth2[&signup=1]: go to Auth0's sign-in page. */
	public function start()
	{
		$settings = $this->auth0Settings();
		$connection = (string) ($_GET['connection'] ?? '');
		if (!in_array($connection, $settings['connections'], true)) {
			$connection = '';
		}
		$this->auth0Begin('signin', $connection, ($_GET['signup'] ?? '') === '1');
	}

	/** POST /auth/link (connection=...): prove control of another sign-in method and add it to this user. */
	public function link()
	{
		$settings = $this->auth0Settings();
		$this->auth0RequirePost();
		if ($this->auth0UserId() === null) {
			ReturnPath::remember($settings['account_path']);
			$this->redirect($settings['login_path']);
		}
		$connection = (string) ($_POST['connection'] ?? '');
		if (!in_array($connection, $settings['connections'], true)) {
			$this->redirect($settings['account_path']);
		}
		$this->auth0Begin('link', $connection, false);
	}

	/** GET /auth/callback: Auth0 sends the visitor back here. */
	public function callback()
	{
		$settings = $this->auth0Settings();
		$pending = $_SESSION['auth0_pending'] ?? null;
		unset($_SESSION['auth0_pending']);
		$state = (string) ($_GET['state'] ?? '');

		if (!is_array($pending) || $state === '' || !hash_equals((string) $pending['state'], $state) || $pending['expires'] < time()) {
			flash('error', 'That sign-in link expired. Please try again.');
			$this->redirect($settings['login_path']);
		}
		$linking = $pending['mode'] === 'link';
		$failurePath = $linking ? $settings['account_path'] : $settings['login_path'];
		if (isset($_GET['error'])) {
			flash('error', $this->auth0DescribeError((string) $_GET['error'], (string) ($_GET['error_description'] ?? '')));
			$this->redirect($failurePath);
		}

		$client = $this->auth0Client();
		try {
			// Linking demands a sign-in within the last 10 minutes, not a remembered Auth0 session.
			$claims = $client->completeAuthorization((string) ($_GET['code'] ?? ''), (string) $pending['verifier'], (string) $pending['nonce'], $linking ? 600 : null);
		} catch (Throwable $e) {
			error_log('pooch_auth0: sign-in failed: '.$e->getMessage());
			flash('error', 'We could not complete sign-in. Please try again.');
			$this->redirect($failurePath);
		}

		$identities = Identities::fromSettings($this->db, $settings);
		if ($linking) {
			$userId = $this->auth0UserId();
			if ($userId === null || $userId !== (int) $pending['user_id']) {
				flash('error', 'Sign in to your account before adding another sign-in method.');
				$this->redirect($settings['login_path']);
			}
			try {
				$identities->link($userId, $claims, $client->issuer());
				flash('notice', 'Sign-in method added.');
			} catch (AlreadyLinked $e) {
				flash('error', $e->getMessage());
			}
			$this->redirect($settings['account_path']);
		}

		$this->auth0CompleteSignIn($identities->signIn($claims, $client->issuer(), fn (array $c): int => $this->auth0CreateUser($c)), $claims);
	}

	/** POST /auth/dev (subject=...): sign in as a local test identity. 404 unless dev_login is on and $config['env'] is 'dev'. */
	public function dev()
	{
		$settings = $this->auth0Settings();
		if (!$settings['dev_login']) {
			$this->notFound();
		}
		$this->auth0RequirePost();
		$subject = (string) preg_replace('/[^A-Za-z0-9._@+-]/', '', (string) ($_POST['subject'] ?? ''));
		if ($subject === '') {
			$this->redirect($settings['login_path']);
		}
		$claims = [
			'sub' => 'dev|'.$subject,
			'email' => str_contains($subject, '@') ? $subject : null,
			'email_verified' => str_contains($subject, '@'),
			'name' => $subject,
		];
		$userId = Identities::fromSettings($this->db, $settings)->signIn($claims, 'dev://local', fn (array $c): int => $this->auth0CreateUser($c));
		$this->auth0CompleteSignIn($userId, $claims);
	}

	/** POST /auth/logout: end the session here and at Auth0. */
	public function logout()
	{
		$settings = $this->auth0Settings();
		$this->auth0RequirePost();
		$_SESSION = [];
		if (session_status() === PHP_SESSION_ACTIVE) {
			session_regenerate_id(true);
		}
		if ($settings['configured']) {
			$this->redirect($this->auth0Client()->logoutUrl($settings['address'].$settings['after_sign_out']), true);
		}
		$this->redirect($settings['after_sign_out']);
	}

	/** The signed-in user's id, or null. */
	protected function auth0UserId(): ?int
	{
		$id = $_SESSION[$this->auth0Settings()['session_key']] ?? null;
		return is_numeric($id) && (int) $id > 0 ? (int) $id : null;
	}

	/** @return array<string,mixed> */
	protected function auth0Settings(): array
	{
		return Settings::fromConfig((array) $this->config);
	}

	protected function auth0Client(): Client
	{
		return Client::fromSettings($this->auth0Settings());
	}

	/** Message shown when Auth0 returns an error instead of a code. */
	protected function auth0DescribeError(string $error, string $description): string
	{
		if ($error === 'access_denied' && stripos($description, 'verify') !== false) {
			return 'Please verify your email address using the link we sent, then sign in again.';
		}
		return 'Sign-in was canceled or could not be completed.';
	}

	private function auth0Begin(string $mode, string $connection, bool $signup): void
	{
		$flow = $this->auth0Client()->beginAuthorization($connection !== '' ? $connection : null, $signup, $mode === 'link');
		$_SESSION['auth0_pending'] = [
			'state' => $flow['state'],
			'nonce' => $flow['nonce'],
			'verifier' => $flow['verifier'],
			'mode' => $mode,
			'user_id' => $mode === 'link' ? $this->auth0UserId() : null,
			'expires' => time() + 900,
		];
		$this->redirect($flow['url'], true);
	}

	private function auth0CompleteSignIn(int $userId, array $claims): void
	{
		$settings = $this->auth0Settings();
		$returnTo = ReturnPath::take($settings['after_sign_in']);
		// New session id on every change of privilege, so a planted id is worthless.
		if (session_status() !== PHP_SESSION_ACTIVE) {
			throw new RuntimeException('pooch_auth0 needs an active session: start one before routing.');
		}
		session_regenerate_id(true);
		$_SESSION[$settings['session_key']] = $userId;
		$this->auth0SignedIn($userId, $claims);
		$this->redirect($returnTo);
	}

	/** POST with a valid Pooch CSRF token (csrfField() in the form), or back to sign-in with a message. */
	private function auth0RequirePost(): void
	{
		if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'POST') {
			header('Allow: POST');
			$this->halt(405, 'Method not allowed');
		}
		if (!csrfTokenIsValid()) {
			flash('error', 'Your session expired. Please try again.');
			$this->redirect($this->auth0Settings()['login_path']);
		}
	}
}
