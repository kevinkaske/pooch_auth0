<?php
declare(strict_types=1);

namespace PoochAuth0;

use DateTimeImmutable;
use DateTimeZone;
use MysqliDb;
use RuntimeException;
use Throwable;

/**
 * Maps verified identities (issuer + subject) to the app's users.
 *
 * Email is contact information only: a matching email never signs anyone in or links an
 * account by itself. Linking a second sign-in method requires the person to authenticate
 * fresh to both, and an identity that belongs to another user is refused. A matching verified
 * email can only suggest an account to connect to (usersWithVerifiedEmail()).
 */
final class Identities
{
    public function __construct(
        private MysqliDb $db,
        private string $table = 'auth0_identities',
        private string $userColumn = 'user_id',
    ) {
    }

    public static function fromSettings(MysqliDb $db, array $settings): self
    {
        return new self($db, $settings['identities_table'], $settings['user_column']);
    }

    /**
     * The user id for a verified identity. The first time an identity signs in, $createUser
     * is called (inside the same transaction) with the claims and must return a new user id.
     *
     * @param callable(array<string,mixed>):int $createUser
     */
    public function signIn(array $claims, string $issuer, callable $createUser): int
    {
        $subject = self::subject($claims);
        return $this->transaction(function () use ($claims, $issuer, $subject, $createUser): int {
            $identity = $this->find($issuer, $subject, true);
            if ($identity !== null) {
                $this->db->rawQuery("UPDATE `{$this->table}` SET email = ?, email_verified = ?, last_used_at = ? WHERE id = ?",
                    [self::email($claims), self::emailVerified($claims), self::now(), (int) $identity['id']]);
                return (int) $identity['user_id'];
            }
            $userId = (int) $createUser($claims);
            if ($userId < 1) {
                throw new RuntimeException('auth0CreateUser() must return the new user\'s id.');
            }
            $this->attach($userId, $claims, $issuer);
            return $userId;
        });
    }

    /**
     * Add a freshly authenticated identity to a signed-in user. Refuses if it already
     * belongs to another user: accounts are never merged automatically.
     */
    public function link(int $userId, array $claims, string $issuer): void
    {
        $subject = self::subject($claims);
        $this->transaction(function () use ($userId, $claims, $issuer, $subject): void {
            $existing = $this->find($issuer, $subject, true);
            if ($existing !== null) {
                if ((int) $existing['user_id'] === $userId) {
                    return;
                }
                throw new AlreadyLinked('That sign-in already belongs to a different account. Contact support to combine accounts.');
            }
            $this->attach($userId, $claims, $issuer);
        });
    }

    /** The user an identity belongs to, or null if it has never signed in. */
    public function userFor(array $claims, string $issuer): ?int
    {
        $row = $this->find($issuer, self::subject($claims));
        return $row !== null ? (int) $row['user_id'] : null;
    }

    /**
     * Users with an identity from $issuer whose email is $email and was verified by the
     * provider. Only for suggesting which account a new sign-in might belong to: the person
     * must still prove control of one of that account's sign-ins before anything is linked.
     *
     * @return list<int>
     */
    public function usersWithVerifiedEmail(string $email, string $issuer): array
    {
        if (trim($email) === '') {
            return [];
        }
        $rows = $this->db->rawQuery("SELECT DISTINCT `{$this->userColumn}` AS user_id FROM `{$this->table}` WHERE issuer = ? AND email = ? AND email_verified = 1 ORDER BY user_id", [$issuer, trim($email)]);
        return is_array($rows) ? array_map(fn (array $r): int => (int) $r['user_id'], $rows) : [];
    }

    /** @return list<array<string,mixed>> The user's identities, oldest first. */
    public function forUser(int $userId): array
    {
        $rows = $this->db->rawQuery("SELECT * FROM `{$this->table}` WHERE `{$this->userColumn}` = ? ORDER BY created_at, id", [$userId]);
        return is_array($rows) ? $rows : [];
    }

    /**
     * The identity's row (id, user_id, issuer, subject), or null. Compared again here because the
     * database may match more loosely: tables made before the binary collation ignore case and
     * accents, and MySQL ignores trailing spaces even with it.
     *
     * @return array<string,mixed>|null
     */
    private function find(string $issuer, string $subject, bool $lock = false): ?array
    {
        $row = $this->db->rawQueryOne("SELECT id, `{$this->userColumn}` AS user_id, issuer, subject FROM `{$this->table}` WHERE issuer = ? AND subject = ?".($lock ? ' FOR UPDATE' : ''), [$issuer, $subject]);
        return is_array($row) && $row !== [] && $row['issuer'] === $issuer && $row['subject'] === $subject ? $row : null;
    }

    private function attach(int $userId, array $claims, string $issuer): void
    {
        $now = self::now();
        $this->db->rawQuery("INSERT INTO `{$this->table}` (`{$this->userColumn}`, issuer, subject, provider, email, email_verified, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [$userId, $issuer, self::subject($claims), Connections::provider(self::subject($claims)), self::email($claims), self::emailVerified($claims), $now, $now]);
        if ($this->db->getLastErrno() !== 0) {
            throw new RuntimeException('Could not save the identity: '.$this->db->getLastError());
        }
    }

    private function transaction(callable $work): mixed
    {
        $this->db->startTransaction();
        try {
            $result = $work();
            $this->db->commit();
            return $result;
        } catch (Throwable $e) {
            $this->db->rollback();
            throw $e;
        }
    }

    private static function subject(array $claims): string
    {
        $subject = $claims['sub'] ?? null;
        if (!is_string($subject) || $subject === '') {
            throw new RuntimeException('Identity has no subject.');
        }
        return $subject;
    }

    private static function email(array $claims): ?string
    {
        return is_string($claims['email'] ?? null) && $claims['email'] !== '' ? $claims['email'] : null;
    }

    private static function emailVerified(array $claims): int
    {
        return (int) (bool) ($claims['email_verified'] ?? false);
    }

    private static function now(): string
    {
        return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d H:i:s.u');
    }
}
