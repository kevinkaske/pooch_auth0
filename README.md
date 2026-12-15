# pooch_auth0

Auth0 sign-in for [Pooch](https://github.com/kevinkaske/pooch) apps. Auth0 hosts the sign-in pages, Google and other social logins, passwords, resets and email verification. Your app gets a verified identity and a user id in the session.

- OpenID Connect Authorization Code flow with PKCE, `state` and `nonce`
- ID tokens verified against Auth0's published RS256 keys (cached, refetched on rotation), plus issuer, audience, nonce and subject checks
- Accounts keyed on **issuer + subject**, never email. A matching email never signs anyone in to someone else's account.
- Linking another sign-in method to an account requires being signed in *and* authenticating fresh to the new one; an identity that belongs to another account is refused
- A new sign-in whose verified email matches an existing account is offered a connection instead of a second account, but only after signing in fresh with that account's existing method
- New session id on sign-in, same-site-only return paths, links to add a sign-in method that carry a session token, CSRF-checked POST-only sign-out
- A development-only test login

Requires PHP 8.3+, Pooch 1.6+ and MySQL.

## Install

```shell
composer require kevinkaske/pooch_auth0
```

## Set up

### 1. Auth0

Create a **Regular Web Application** in Auth0.

- **Allowed Callback URLs:** `https://<your app>/auth/callback`
- **Allowed Logout URLs:** `https://<your app>/`

`<your app>` includes the folder when the app is served from one (Pooch's `controller_indent`): `https://example.com/portal/auth/callback`. The library builds both URLs from `$config['address']` plus that folder, the same way Pooch's `getAddress()` does. All of the library's paths (`callback_path`, `login_path`, `after_sign_in`, return paths and so on) leave the folder out.
- Signing algorithm: **RS256** (the default)
- Enable the connections you want (for example `google-oauth2` and `Username-Password-Authentication`) for the application.

**Pick the final domain before launch.** Identities are stored with the issuer, `https://<domain>/`. If you change `domain` later (including switching to an Auth0 custom domain), every existing user signs in as a new account.

### 2. Config

In `config/config.php`:

```php
$config['auth0'] = array(
	'domain' => getenv('AUTH0_DOMAIN'),          // host only: example.us.auth0.com
	'client_id' => getenv('AUTH0_CLIENT_ID'),
	'client_secret' => getenv('AUTH0_CLIENT_SECRET'),
	'connections' => array('google-oauth2', 'Username-Password-Authentication'), // buttons, in order
);
```

Keep the client secret out of version control.

All settings, with their defaults:

| Key | Default | |
| --- | --- | --- |
| `domain`, `client_id`, `client_secret` | `''` | From the Auth0 application. Sign-in is off until all three are set (a missing environment variable counts as not set). |
| `connections` | `google-oauth2`, `Username-Password-Authentication` | Auth0 connection names offered on the sign-in page. `/auth/start` ignores any other. |
| `dev_login` | `false` | Sign in as a local test identity without Auth0. Only works when `$config['env']` is `'dev'`. |
| `identities_table` | `auth0_identities` | Table the library stores identities in. |
| `user_column` | `user_id` | Column in that table that holds your user's id. |
| `session_key` | `user_id` | `$_SESSION` key that holds the signed-in user's id. |
| `callback_path` | `/auth/callback` | Must match the Allowed Callback URL. |
| `login_path` | `/login` | Where sign-in errors send the visitor. Route it to `auth/login`. |
| `after_sign_in` | `/` | Where to go after sign-in when no return path was remembered. |
| `after_sign_out` | `/` | Where to go after sign-out. Must be an Allowed Logout URL. |
| `account_path` | `/account` | Where linking a sign-in method starts and ends. |
| `offer_connect` | `true` | Offer to connect a new sign-in to an existing account with the same verified email (see [Connecting by email](#connecting-by-email)). |
| `connect_path` | `/auth/connect` | The page that makes that offer. |
| `one_account_per_email` | `false` | Never let two accounts share a verified email (see [One account per email](#one-account-per-email)). Turns on `offer_connect`. |
| `cache_dir` | system temp folder | Where Auth0's signing keys are cached. The file is ignored unless it belongs to the user PHP runs as and nobody else can write it. |

### 3. Table

Copy `setup/20260101000000_create_auth0_identities.php` into your migrations folder, give it a current timestamp, and run `vendor/bin/phinx migrate`. It expects a `users` table with an `id` column; edit it if yours differs. (`setup/20261214000000_match_auth0_identities_exactly.php` is only for [upgrading](#upgrading).)

### 4. Controller

Create `controllers/auth_controller.php` (a copy is in `setup/`):

```php
<?php
class AuthController extends ApplicationController{
	use PoochAuth0\Auth0Actions;

	// link and confirm are links (StartLinks), not forms: see "Adding a sign-in method".
	public $post_only_actions = array('separate', 'logout', 'dev');

	// The first time an identity signs in: create a user and return its id.
	protected function auth0CreateUser(array $claims): int {
		return (int) $this->db->insert('users', array(
			'name' => isset($claims['name']) ? $claims['name'] : null,
			'email' => isset($claims['email']) ? $claims['email'] : null, // contact only
			'created_at' => gmdate('Y-m-d H:i:s'),
		));
	}
}
```

`auth0CreateUser()` runs in the same transaction that records the identity. **Never look up an existing user by email in it:** an identity provider's email is not proof that it's the same person.

Optional: override `auth0SignedIn(int $userId, array $claims)` to run code after every sign-in (refresh a profile, clear other session state), or `auth0DescribeError()` to change the message shown when Auth0 reports an error.

The controller gets these actions:

| Route | |
| --- | --- |
| `GET /auth/login[?return=/path]` | Renders your `views/auth/login.php` with `$view_data['connections']`, `['configured']` and `['dev_login']`. Remembers `return` (same-site paths only). |
| `GET /auth/start?connection=…[&signup=1]` | Sends the visitor to Auth0. |
| `GET /auth/callback` | Verifies the result, signs in or links, and redirects. |
| `GET /auth/link?connection=…&token=…` | Adds another sign-in method to the signed-in user. Build the URL with `StartLinks::link()`. |
| `GET /auth/connect` | Renders your `views/auth/connect.php` when a new sign-in matches an existing account (see below). |
| `GET /auth/confirm?connection=…&token=…` | Build the URL with `StartLinks::confirm()`. Signs in fresh with the existing account's method, then connects the new sign-in to it. |
| `POST /auth/separate` | Declines and creates a separate account for the new sign-in. |
| `POST /auth/logout` | Ends the session here and at Auth0. |
| `POST /auth/dev` (`subject`) | Development-only test login (404 otherwise). |

To change an action, declare it in your controller. To call the library's version from yours, alias it as protected so it isn't routable:

```php
use PoochAuth0\Auth0Actions { login as protected auth0Login; }

function login(){
	$this->addToApplicationData('title', 'Sign in');
	$this->auth0Login();
}
```

### 5. Routes and views

Give sign-in and sign-out friendly paths in `config/routes.php`:

```php
$config['routes'] = array(
	array('/login', 'auth', 'login'),
	array('/logout', 'auth', 'logout'),
);
```

Create `views/auth/login.php` and `views/auth/connect.php` (starting points are in `setup/views/auth/`). Every form that posts to the auth actions needs `<?php echo csrfField(); ?>`, and links and forms start with `basePath()` so they work when the app is served from a folder. Sign-out is a form, not a link:

```php
<form method="post" action="<?php echo h(basePath()); ?>/logout"><?php echo csrfField(); ?><button type="submit">Sign out</button></form>
```

### 6. Use it

Add `PoochAuth0\SignedIn` to your `ApplicationController` and load the user there:

```php
class ApplicationController extends Controller{
	use PoochAuth0\SignedIn;

	public $user = null;

	function __construct($controller, $action, $id) {
		parent::__construct($controller, $action, $id);
		$userId = $this->auth0UserId();
		if ($userId !== null) {
			$this->user = $this->db->where('id', $userId)->getOne('users');
			if (!$this->user) {
				$this->auth0ForgetUser(); // the user was deleted
			}
		}
	}
}
```

In an action that needs a signed-in user, call `requireSignIn()`. It returns the user's id, or sends the visitor to sign in and brings them back to the page they asked for afterwards:

```php
function index(){
	$userId = $this->requireSignIn();
	// ...
}
```

`requireSignIn('/account')` returns them somewhere else instead. `PoochAuth0\ReturnPath::remember($path)` does the remembering on its own if you redirect to sign-in yourself.

On an account page, list the user's sign-in methods and offer the rest:

```php
$settings = PoochAuth0\Settings::fromConfig($this->config);
$identities = PoochAuth0\Identities::fromSettings($this->db, $settings)->forUser($userId);
$linkable = PoochAuth0\Connections::linkable($settings['connections'], $identities);
```

Each identity row has `provider` (`google`, `email`, `apple`, …; `Connections::providerLabel()` names it), `email`, `email_verified`, `issuer` and `subject`. Link with a link to `StartLinks::link($connection)`, not a form. Browsers apply CSP `form-action` to every redirect after a form is submitted, and Auth0 passes the visitor on to the provider (`accounts.google.com`, …), so a form would be silently stopped. The URL carries a token derived from the session's CSRF token, so another site can't start the flow. (A POST form with `csrfField()` still works if your CSP allows the providers in `form-action`; leave `link` and `confirm` out of `$post_only_actions` either way.)

The session must be started before Pooch routes the request (Pooch starts one itself when `csrf_protection` is on). Serve the app over HTTPS in production.

## Connecting by email

Auth0 treats Google and email-and-password as separate sign-ins even when the email is the same, so someone who signed up with one and later uses the other would get a second, empty account. When `offer_connect` is on (the default), a sign-in the app has never seen, whose email the provider verified, is checked against the verified emails of existing sign-ins from the same Auth0 domain. If one matches, no account is created yet: the visitor goes to `connect_path`, where your `views/auth/connect.php` gets:

- `$view_data['email']`: the matching address
- `$view_data['provider']`: the new sign-in's provider (`email`, `google`, …)
- `$view_data['connections']`: the existing account's sign-in methods, as connection names
- `$view_data['allow_separate']`: whether to offer a separate account (false with `one_account_per_email`)

Each connection is a link to `StartLinks::confirm($connection)` (a link, not a form, for the same reason as `/auth/link`). That sends them to Auth0 to sign in **fresh** with the existing method (`prompt=login`, checked `auth_time`). Only if that sign-in belongs to the matched account is the new sign-in connected to it; anything else connects nothing. A form posting to `/auth/separate` creates a separate account instead. The offer lasts 15 minutes.

The email match only decides what to offer. It never signs anyone in or links anything by itself, because an email address on a sign-in isn't proof of who controls the account.

### One account per email

With `one_account_per_email` on:

- A new sign-in whose verified email belongs to an existing account must connect to it. `/auth/separate` is refused, so hide that form when `$view_data['allow_separate']` is false.
- A new sign-in with an **unverified** email is refused with a message to verify it first. Otherwise the same address could later be verified on a second account. Turn on email verification in Auth0.
- On the account page, adding a sign-in method whose verified email belongs to another account is refused.

Emails are compared within one Auth0 domain, without regard to case. Sign-ins without an email (rare) still open an account. Someone who can no longer use their original sign-in method has to contact you, so tell them how on the connect page.

## Upgrading

[CHANGELOG.md](CHANGELOG.md) lists what changed in each release.

**From 0.5.1 or earlier:** the `auth0_identities` table ignored case and accents when matching an identity, and indexed only part of it. Copy `setup/20261214000000_match_auth0_identities_exactly.php` into your migrations folder, give it a current timestamp, change the table name if yours differs, and run `vendor/bin/phinx migrate`. It keeps every row. Until you run it, a sign-in whose subject differs from an existing one only in case or accents fails with an error; it can't open the other account.

## Tests

```shell
composer install
vendor/bin/phpunit
```

The identity tests use MySQL (`DB_HOST`, `DB_PORT`, `DB_USERNAME`, `DB_PASSWORD`, database `DB_TEST_DATABASE`, default `pooch_auth0_test`) and are skipped when no server is reachable.

## License

MIT
