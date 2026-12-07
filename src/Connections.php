<?php
declare(strict_types=1);

namespace PoochAuth0;

/** Names and labels for Auth0 connections and the providers behind them. */
final class Connections
{
    /** Provider for an Auth0 subject such as "google-oauth2|1234" or "auth0|abcd". */
    public static function provider(string $subject): string
    {
        $prefix = strstr($subject, '|', true);
        return match ($prefix) {
            'google-oauth2' => 'google',
            'auth0', 'email' => 'email',
            'apple' => 'apple',
            'facebook' => 'facebook',
            false, '' => 'unknown',
            default => substr((string) $prefix, 0, 64),
        };
    }

    /** Provider for an Auth0 connection name. */
    public static function connectionProvider(string $connection): string
    {
        return match ($connection) {
            'google-oauth2' => 'google',
            'Username-Password-Authentication', 'email' => 'email',
            'apple' => 'apple',
            'facebook' => 'facebook',
            default => strtolower($connection),
        };
    }

    /** Button text for a connection. */
    public static function connectionLabel(string $connection): string
    {
        return match (self::connectionProvider($connection)) {
            'google' => 'Continue with Google',
            'email' => 'Continue with email',
            'apple' => 'Sign in with Apple',
            'facebook' => 'Continue with Facebook',
            default => 'Continue with '.$connection,
        };
    }

    /** Name for a stored identity's provider. */
    public static function providerLabel(string $provider): string
    {
        return match ($provider) {
            'google' => 'Google',
            'email' => 'Email',
            'apple' => 'Apple',
            'facebook' => 'Facebook',
            'dev' => 'Development login',
            default => ucfirst($provider),
        };
    }

    /**
     * The connections a user could still add, given their identities.
     *
     * @param list<string> $connections
     * @param list<array<string,mixed>> $identities
     * @return list<string>
     */
    public static function linkable(array $connections, array $identities): array
    {
        $linked = array_map(fn ($identity) => (string) $identity['provider'], $identities);
        return array_values(array_filter($connections, fn ($c) => !in_array(self::connectionProvider($c), $linked, true)));
    }
}
