<?php
declare(strict_types=1);

namespace PoochAuth0;

/**
 * Who is signed in, for every controller. Use it in your ApplicationController:
 *
 *   class ApplicationController extends Controller{
 *       use PoochAuth0\SignedIn;
 *
 *       function __construct($controller, $action, $id) {
 *           parent::__construct($controller, $action, $id);
 *           $userId = $this->auth0UserId();
 *           $this->user = $userId === null ? null : $this->db->where('id', $userId)->getOne('users');
 *       }
 *   }
 *
 * and in an action that needs a signed-in user:
 *
 *   $userId = $this->requireSignIn();
 *
 * Methods declared in ApplicationController are never routable in Pooch, so none of these
 * can be reached by URL.
 */
trait SignedIn
{
	/** The signed-in user's id, or null. */
	protected function auth0UserId(): ?int
	{
		$id = $_SESSION[$this->auth0Settings()['session_key']] ?? null;
		return is_numeric($id) && (int) $id > 0 ? (int) $id : null;
	}

	/**
	 * The signed-in user's id. Anyone else is sent to sign in, and brought back afterwards to
	 * $returnPath (default: the page they asked for; only same-site paths are kept).
	 */
	protected function requireSignIn(?string $returnPath = null): int
	{
		$userId = $this->auth0UserId();
		if ($userId !== null) {
			return $userId;
		}
		ReturnPath::remember($returnPath ?? currentPath()); // currentPath(): without the app's folder, as redirect() expects
		$this->redirect($this->auth0Settings()['login_path']);
		return 0; // not reached: redirect() exits
	}

	/** Sign the current visitor out of this app only (not Auth0), e.g. when their user no longer exists. */
	protected function auth0ForgetUser(): void
	{
		unset($_SESSION[$this->auth0Settings()['session_key']]);
	}

	/** @return array<string,mixed> */
	protected function auth0Settings(): array
	{
		return Settings::fromConfig((array) $this->config);
	}
}
