<?php
use Phinx\Migration\AbstractMigration;

/**
 * Copy into your app's db/migrations folder (rename the timestamp to now), then run
 * vendor/bin/phinx migrate. Change `users` / `user_id` if your users table is named
 * differently, and set identities_table / user_column in $config['auth0'] to match.
 */
final class CreateAuth0Identities extends AbstractMigration
{
    public function up(): void
    {
        $this->execute("CREATE TABLE auth0_identities (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL,
            issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT 'Matched exactly, so a binary collation.',
            subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            provider VARCHAR(64) NOT NULL,
            email VARCHAR(320) NULL COMMENT 'Contact only. Never used to find or link accounts.',
            email_verified TINYINT(1) NOT NULL DEFAULT 0,
            created_at DATETIME(6) NOT NULL,
            last_used_at DATETIME(6) NULL,
            UNIQUE KEY auth0_identities_issuer_subject (issuer, subject),
            KEY auth0_identities_user (user_id),
            CONSTRAINT auth0_identities_user_fk FOREIGN KEY (user_id) REFERENCES users (id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    }

    public function down(): void
    {
        $this->execute('DROP TABLE auth0_identities');
    }
}
