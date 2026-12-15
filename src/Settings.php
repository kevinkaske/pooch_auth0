<?php
declare(strict_types=1);

namespace PoochAuth0;

use InvalidArgumentException;

/**
 * Reads $config['auth0'] and fills in defaults.
 *
 *   $config['auth0'] = array(
 *       'domain'        => 'example.us.auth0.com',  // or your Auth0 custom domain; never change it after launch
 *       'client_id'     => '...',
 *       'client_secret' => '...',
 *       'connections'   => array('google-oauth2', 'Username-Password-Authentication'),
 *   );
 */
final class Settings
{
    private const DEFAULTS = [
        'domain' => '',
        'client_id' => '',
        'client_secret' => '',
        // Auth0 connection names offered as sign-in buttons, in order.
        'connections' => ['google-oauth2', 'Username-Password-Authentication'],
        // Sign in as a local test identity without Auth0. Only honoured when $config['env'] is 'dev'.
        'dev_login' => false,
        // Where identities are stored, and the column that points at your users table.
        'identities_table' => 'auth0_identities',
        'user_column' => 'user_id',
        // $_SESSION key that holds the signed-in user's id.
        'session_key' => 'user_id',
        // Paths in your app.
        'callback_path' => '/auth/callback',
        'login_path' => '/login',
        'after_sign_in' => '/',
        'after_sign_out' => '/',
        'account_path' => '/account',
        // When a new sign-in's verified email matches a verified sign-in on an existing account,
        // offer to connect it to that account (the person must sign in with the existing method
        // to prove it's theirs) instead of creating a second account.
        'offer_connect' => true,
        // Never let two accounts share a verified email: a new sign-in whose email belongs to an
        // account must connect to it (no separate account), new sign-ins with an unverified email
        // are refused until it's verified, and a sign-in method whose email belongs to another
        // account can't be added. Turns offer_connect on.
        'one_account_per_email' => false,
        // The page that makes that offer: the connect action (views/auth/connect.php).
        'connect_path' => '/auth/connect',
        // Where Auth0's signing keys are cached between requests (default: the system temp folder).
        'cache_dir' => null,
    ];

    /** @return array<string,mixed> */
    public static function fromConfig(array $config): array
    {
        $settings = array_merge(self::DEFAULTS, is_array($config['auth0'] ?? null) ? $config['auth0'] : []);
        // getenv() gives false for a variable that isn't set: that's "not configured", like ''.
        foreach (['domain', 'client_id', 'client_secret'] as $name) {
            $settings[$name] = trim((string) $settings[$name]);
        }
        $settings['connections'] = array_values(array_filter(array_map('trim', (array) $settings['connections']), 'strlen'));
        $settings['dev_login'] = (bool) $settings['dev_login'] && ($config['env'] ?? 'prod') === 'dev';
        $settings['configured'] = $settings['domain'] !== '' && $settings['client_id'] !== '' && $settings['client_secret'] !== '';
        $settings['cache_dir'] = (string) ($settings['cache_dir'] ?? sys_get_temp_dir());
        // The app's own URL, folder included (Pooch's address + controller_indent), like getAddress().
        $settings['address'] = rtrim((string) ($config['address'] ?? ''), '/').self::folder($config);
        foreach (['identities_table', 'user_column'] as $name) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', (string) $settings[$name])) {
                throw new InvalidArgumentException("auth0 {$name} must be a plain table or column name.");
            }
        }
        $settings['one_account_per_email'] = (bool) $settings['one_account_per_email'];
        $settings['offer_connect'] = (bool) $settings['offer_connect'] || $settings['one_account_per_email'];
        foreach (['callback_path', 'login_path', 'after_sign_in', 'after_sign_out', 'account_path', 'connect_path'] as $name) {
            $settings[$name] = ReturnPath::safe((string) $settings[$name], '/');
        }
        return $settings;
    }

    /** '/portal' when the app is served from a folder (Pooch's controller_indent), else ''. Same rules as Pooch's getControllerIndentDirectoryPath(). */
    private static function folder(array $config): string
    {
        $indent = $config['controller_indent'] ?? false;
        $folder = '';
        if (is_string($indent)) {
            $folder = trim($indent);
        }
        if ($folder === '' && $indent && is_string($config['controller_indent_directory'] ?? null)) {
            $folder = trim($config['controller_indent_directory']);
        }
        $folder = trim(str_replace('\\', '/', $folder), '/');
        return $folder === '' ? '' : '/'.$folder;
    }
}
