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
 * Routes: /auth/login (show views/auth/login.php), /auth/start, /auth/callback,
 * /auth/connect (show views/auth/connect.php), /auth/link and /auth/confirm (links built with
 * StartLinks), and the POST-only /auth/separate, /auth/logout and /auth/dev. Pooch routes the trait's public methods
 * like any action; every helper here is private or protected so it can't be reached by URL.
 * Override an action by declaring it in your controller (alias the trait's version, e.g.
 * `use Auth0Actions { login as protected auth0Login; }`, to call it from yours).
 */
trait Auth0Actions
{
	use SignedIn;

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

	/**
	 * GET /auth/link?connection=...&token=... (StartLinks::link()), or a POST form: prove control
	 * of another sign-in method and add it to this user.
	 */
	public function link()
	{
		$settings = $this->auth0Settings();
		$this->requireSignIn($settings['account_path']);
		$this->auth0RequireStartRequest($settings['account_path']);
		$connection = $this->auth0RequestedConnection();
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
		$confirming = $pending['mode'] === 'confirm';
		$failurePath = $linking ? $settings['account_path'] : ($confirming ? $settings['connect_path'] : $settings['login_path']);
		if (isset($_GET['error'])) {
			flash('error', $this->auth0DescribeError((string) $_GET['error'], (string) ($_GET['error_description'] ?? '')));
			$this->redirect($failurePath);
		}

		$client = $this->auth0Client();
		try {
			// Linking and confirming demand a sign-in within the last 10 minutes, not a remembered Auth0 session.
			$claims = $client->completeAuthorization((string) ($_GET['code'] ?? ''), (string) $pending['verifier'], (string) $pending['nonce'], ($linking || $confirming) ? 600 : null);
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
			if ($settings['one_account_per_email'] && $this->auth0EmailBelongsToAnotherUser($identities, $claims, $client->issuer(), $userId)) {
				flash('error', 'That sign-in uses an email address that belongs to a different account. Contact support to combine accounts.');
				$this->redirect($settings['account_path']);
			}
			try {
				$identities->link($userId, $claims, $client->issuer());
				flash('notice', 'Sign-in method added.');
			} catch (AlreadyLinked $e) {
				flash('error', $e->getMessage());
			}
			$this->redirect($settings['account_path']);
		}

		if ($confirming) {
			$this->auth0FinishConfirm($identities, $claims, $client->issuer());
		}

		// A sign-in we haven't seen before whose verified email matches an existing account:
		// offer to connect it instead of quietly creating a second account.
		$this->auth0SignInOrOffer($identities, $claims, $client->issuer());
	}

	/**
	 * GET /auth/connect: a new sign-in matches an existing account's verified email. Renders
	 * your views/auth/connect.php with $view_data['email'], ['provider'] (the new sign-in's,
	 * e.g. 'email') and ['connections'] (the existing account's sign-in methods to confirm with).
	 */
	public function connect()
	{
		$settings = $this->auth0Settings();
		$offer = $this->auth0ConnectOffer();
		$providers = [];
		$identities = Identities::fromSettings($this->db, $settings);
		foreach ($offer['users'] as $userId) {
			foreach ($identities->forUser((int) $userId) as $identity) {
				if ($identity['issuer'] === $offer['issuer']) {
					$providers[] = (string) $identity['provider'];
				}
			}
		}
		$this->values = array_merge((array) $this->values, [
			'email' => (string) ($offer['claims']['email'] ?? ''),
			'provider' => Connections::provider((string) $offer['claims']['sub']),
			'allow_separate' => (bool) ($offer['separate'] ?? true),
			'connections' => array_values(array_filter($settings['connections'], fn (string $c): bool => in_array(Connections::connectionProvider($c), $providers, true))),
		]);
	}

	/**
	 * GET /auth/confirm?connection=...&token=... (StartLinks::confirm()), or a POST form: sign in
	 * with the existing account's method to connect the new sign-in to it.
	 */
	public function confirm()
	{
		$settings = $this->auth0Settings();
		$this->auth0ConnectOffer();
		$this->auth0RequireStartRequest($settings['connect_path']);
		$connection = $this->auth0RequestedConnection();
		if (!in_array($connection, $settings['connections'], true)) {
			$this->redirect($settings['connect_path']);
		}
		$this->auth0Begin('confirm', $connection, false);
	}

	/** POST /auth/separate: decline the offer and create a separate account for the new sign-in. */
	public function separate()
	{
		$settings = $this->auth0Settings();
		$this->auth0RequirePost();
		$offer = $this->auth0ConnectOffer();
		if (!($offer['separate'] ?? true)) {
			flash('error', 'An account with this email already exists. Sign in the way you did before to connect to it.');
			$this->redirect($settings['connect_path']);
		}
		unset($_SESSION['auth0_connect']);
		$userId = Identities::fromSettings($this->db, $settings)->signIn($offer['claims'], (string) $offer['issuer'], fn (array $c): int => $this->auth0CreateUser($c));
		$this->auth0CompleteSignIn($userId, $offer['claims']);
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

	/**
	 * A verified sign-in (not linking or confirming): sign in, or for a sign-in the app has never
	 * seen whose email matches an existing account, offer to connect instead (connect_path).
	 * With one_account_per_email, an unverified email can't open a new account.
	 */
	private function auth0SignInOrOffer(Identities $identities, array $claims, string $issuer): void
	{
		$settings = $this->auth0Settings();
		if ($settings['offer_connect'] && $identities->userFor($claims, $issuer) === null) {
			$email = is_string($claims['email'] ?? null) ? trim($claims['email']) : '';
			$verified = ($claims['email_verified'] ?? false) === true;
			// Strict mode: an unverified address can't open a new account, or the same address
			// could later turn up verified on a second one.
			if ($settings['one_account_per_email'] && $email !== '' && !$verified) {
				flash('error', 'Please verify your email address using the link we sent, then sign in again.');
				$this->redirect($settings['login_path']);
			}
			$candidates = $verified && $email !== '' ? $identities->usersWithVerifiedEmail($email, $issuer) : [];
			if ($candidates !== []) {
				$_SESSION['auth0_connect'] = ['claims' => $claims, 'issuer' => $issuer, 'users' => $candidates,
					'separate' => !$settings['one_account_per_email'], 'expires' => time() + 900];
				$this->redirect($settings['connect_path']);
			}
		}

		$this->auth0CompleteSignIn($identities->signIn($claims, $issuer, fn (array $c): int => $this->auth0CreateUser($c)), $claims);
	}

	/** True when $claims carry a verified email that already belongs to a user other than $userId. */
	private function auth0EmailBelongsToAnotherUser(Identities $identities, array $claims, string $issuer, int $userId): bool
	{
		if (($claims['email_verified'] ?? false) !== true || !is_string($claims['email'] ?? null)) {
			return false;
		}
		return array_values(array_diff($identities->usersWithVerifiedEmail($claims['email'], $issuer), [$userId])) !== [];
	}

	/** The pending connect offer from the session, or back to sign-in when there is none (or it expired). */
	private function auth0ConnectOffer(): array
	{
		$offer = $_SESSION['auth0_connect'] ?? null;
		if (!is_array($offer) || !isset($offer['claims']['sub'], $offer['issuer'], $offer['users'], $offer['expires']) || $offer['expires'] < time()) {
			unset($_SESSION['auth0_connect']);
			flash('error', 'That sign-in expired. Please sign in again.');
			$this->redirect($this->auth0Settings()['login_path']);
		}
		return $offer;
	}

	/**
	 * The person just signed in fresh with $claims. If that sign-in belongs to one of the
	 * accounts the offer suggested, connect the offer's new sign-in to it and sign in.
	 */
	private function auth0FinishConfirm(Identities $identities, array $claims, string $issuer): void
	{
		$settings = $this->auth0Settings();
		$offer = $this->auth0ConnectOffer();
		$userId = $issuer === $offer['issuer'] ? $identities->userFor($claims, $issuer) : null;
		if ($userId === null || !in_array($userId, array_map('intval', $offer['users']), true)) {
			flash('error', 'That sign-in isn\'t part of the account with this email. Choose one of the options below.');
			$this->redirect($settings['connect_path']);
		}
		try {
			$identities->link($userId, $offer['claims'], (string) $offer['issuer']);
		} catch (AlreadyLinked $e) {
			unset($_SESSION['auth0_connect']);
			flash('error', $e->getMessage());
			$this->redirect($settings['login_path']);
		}
		unset($_SESSION['auth0_connect']);
		$identities->signIn($claims, $issuer, fn (array $c): int => throw new RuntimeException('Identity disappeared during sign-in.'));
		flash('notice', 'Your '.Connections::providerLabel(Connections::provider((string) $offer['claims']['sub'])).' sign-in is now connected to your account.');
		$this->auth0CompleteSignIn($userId, $claims);
	}

	private function auth0Begin(string $mode, string $connection, bool $signup): void
	{
		$settings = $this->auth0Settings();
		if (!$settings['configured']) {
			error_log('pooch_auth0: sign-in is not configured: set domain, client_id and client_secret in $config[\'auth0\'].');
			flash('error', 'Sign-in is not configured yet.');
			$this->redirect($settings['login_path']);
		}
		$flow = $this->auth0Client()->beginAuthorization($connection !== '' ? $connection : null, $signup, $mode === 'link' || $mode === 'confirm');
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
		unset($_SESSION['auth0_connect']);
		$_SESSION[$settings['session_key']] = $userId;
		$this->auth0SignedIn($userId, $claims);
		$this->redirect($returnTo);
	}

	/** link/confirm: a POST with the CSRF token, or a GET with a StartLinks token. */
	private function auth0RequireStartRequest(string $failurePath): void
	{
		if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST') {
			$this->auth0RequirePost();
			return;
		}
		if (!StartLinks::isValid($_GET['token'] ?? null)) {
			flash('error', 'That link has expired. Please try again.');
			$this->redirect($failurePath);
		}
	}

	private function auth0RequestedConnection(): string
	{
		$connection = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST' ? ($_POST['connection'] ?? '') : ($_GET['connection'] ?? '');
		return is_string($connection) ? $connection : '';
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
