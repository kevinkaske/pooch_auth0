<?php

declare(strict_types=1);

namespace PoochAuth0;

/**
 * Links (not forms) that start a fresh sign-in to add or confirm a sign-in method.
 *
 * Browsers apply CSP form-action to every redirect after a form is submitted, and Auth0 passes
 * the visitor on to the provider (accounts.google.com, …), so a form posting to /auth/link or
 * /auth/confirm is silently stopped. A link isn't. The link carries a token derived from the
 * session's CSRF token, so another site can't start these flows for a visitor.
 */
final class StartLinks
{
    /** GET URL that adds $connection to the signed-in user (the account page). */
    public static function link(string $connection): string
    {
        return self::url('/auth/link', $connection);
    }

    /** GET URL that confirms the existing account with $connection (the connect page). */
    public static function confirm(string $connection): string
    {
        return self::url('/auth/confirm', $connection);
    }

    public static function token(): string
    {
        return self::tokenFor(csrfToken());
    }

    public static function isValid(mixed $given): bool
    {
        $secret = $_SESSION['pooch_csrf_token'] ?? '';
        return is_string($secret) && $secret !== '' && is_string($given) && hash_equals(self::tokenFor($secret), $given);
    }

    /** The link token for a session's CSRF token: never the CSRF token itself, which stays out of URLs. */
    public static function tokenFor(string $csrfToken): string
    {
        return hash_hmac('sha256', 'pooch_auth0 start link', $csrfToken);
    }

    private static function url(string $path, string $connection): string
    {
        return basePath().$path.'?'.http_build_query(['connection' => $connection, 'token' => self::token()], '', '&', PHP_QUERY_RFC3986);
    }
}
