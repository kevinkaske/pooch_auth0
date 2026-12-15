# Changelog

What changed in each pooch_auth0 release.

## [0.6.0] - 2026-12-14
Existing apps need to run a migration: see [Upgrading](README.md#upgrading).

### Fixed
- **Security:** identities are now matched exactly. The `auth0_identities` table compared issuer and subject without
  regard to case or accents, so `auth0|Same`, `auth0|same` and `auth0|Sáme` signed in to the same account. The setup
  migration now gives both columns a binary collation, and `setup/20261214000000_match_auth0_identities_exactly.php`
  changes existing tables. The library also checks for itself that a row matches exactly, so an app that hasn't run the
  migration yet refuses the second sign-in with an error instead of opening someone else's account.
- The unique index covers the whole issuer and subject instead of the first 191 characters of each, so long subjects
  that differ only at the end no longer collide.
- **Security:** Auth0's cached signing keys are only used if the file belongs to the user PHP runs as, isn't writable by
  anyone else and isn't a link. With the default `cache_dir` (the system temp folder), another account on a shared server
  could plant a key there and `Client::verifyIdToken()` would accept tokens signed with it. Sign-in itself wasn't
  exposed, because its tokens come straight from Auth0. The cache file is also written without following links.
- A missing environment variable (`getenv()` returns `false`) in `client_id` or `client_secret` counts as not
  configured, instead of showing sign-in buttons that end in a 500 error.
- `/auth/start`, `/auth/link` and `/auth/confirm` go to the sign-in page with a message when Auth0 isn't configured,
  instead of a 500 error.
- Verifying a token no longer changes `JWT::$leeway` for the rest of the app.
- README: the sign-out form works in an app served from a folder, and `/auth/link` is described as a link with a token
  everywhere, not as POST-only.

[0.6.0]: https://github.com/kevinkaske/pooch_auth0/compare/v0.5.1...v0.6.0
