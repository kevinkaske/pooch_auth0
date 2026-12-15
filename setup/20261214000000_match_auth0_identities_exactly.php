<?php
use Phinx\Migration\AbstractMigration;

/**
 * Only for apps whose auth0_identities table was created before this release (see
 * "Upgrading" in the README). New apps get the same columns from create_auth0_identities.
 *
 * Copy into your app's db/migrations folder (rename the timestamp to now), then run
 * vendor/bin/phinx migrate. Change `auth0_identities` if your table is named differently.
 * Existing rows are kept as they are.
 */
final class MatchAuth0IdentitiesExactly extends AbstractMigration
{
    public function up(): void
    {
        $this->execute("ALTER TABLE auth0_identities
            DROP INDEX auth0_identities_issuer_subject,
            MODIFY issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            MODIFY subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            ADD UNIQUE KEY auth0_identities_issuer_subject (issuer, subject)");
    }

    /** Fails if identities that differ only in case or accents have signed in since. */
    public function down(): void
    {
        $this->execute("ALTER TABLE auth0_identities
            DROP INDEX auth0_identities_issuer_subject,
            MODIFY issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
            MODIFY subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
            ADD UNIQUE KEY auth0_identities_issuer_subject (issuer(191), subject(191))");
    }
}
