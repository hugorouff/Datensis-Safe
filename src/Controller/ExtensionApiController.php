<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\User;
use App\Security\TrustedDevice;
use App\Security\LoginLockout;
use App\Security\EmailOtpSender;
use App\Security\EmailOtpCode;
use App\Entity\SecureSend;
use App\Entity\VaultEntry;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Uid\Uuid;

/** API exclusivement pour le popup de l'extension.
 * Aucun cookie de session, aucune donnee en clair et aucun jeton persistant dans le navigateur.
 * Les jetons opaques expires sont haches en base et doivent etre presentes via Authorization.
 */
#[Route('/api/extension')]
final class ExtensionApiController extends AbstractController
{
    public function __construct(
        #[Autowire('%app.vault_2fa_enabled%')] private readonly bool $twoFactorEnabled,
        private readonly TrustedDevice $trusted,
        private readonly LoginLockout $lockout,
        private readonly EmailOtpSender $otpSender,
    ) {}

    private function respond(array $value, int $status = 200): JsonResponse
    {
        return new JsonResponse($value, $status, [
            'Cache-Control' => 'no-store, private',
            'Pragma' => 'no-cache',
        ]);
    }

    private function blocked(int $seconds): JsonResponse
    {
        $response = $this->respond(['error' => 'Connexion temporairement bloquee apres cinq tentatives incorrectes.', 'retryAfter' => $seconds], 429);
        $response->headers->set('Retry-After', (string) $seconds);
        return $response;
    }

    private function input(Request $request): ?array
    {
        if (strlen($request->getContent()) > 40000) return null;
        try {
            $input = json_decode($request->getContent(), true, 12, JSON_THROW_ON_ERROR);
            return is_array($input) ? $input : null;
        } catch (\JsonException) {
            return null;
        }
    }

    private function envelope(mixed $payload): ?string
    {
        if (!is_array($payload) || ($payload['v'] ?? null) !== 1 ||
            !is_string($payload['iv'] ?? null) || !is_string($payload['data'] ?? null)) return null;
        $iv = base64_decode($payload['iv'], true);
        $ciphertext = base64_decode($payload['data'], true);
        if ($iv === false || strlen($iv) !== 12 || $ciphertext === false ||
            strlen($ciphertext) < 16 || strlen($ciphertext) > 30000) return null;
        return json_encode(['v' => 1, 'iv' => $payload['iv'], 'data' => $payload['data']], JSON_THROW_ON_ERROR);
    }

    private function sessionHash(string $token): string
    {
        return hash('sha256', ($this->twoFactorEnabled ? 'safe-2fa-v2|' : '').$token);
    }

    private function account(Request $request, EntityManagerInterface $em): ?User
    {
        $header = (string) $request->headers->get('Authorization', '');
        if (!preg_match('/^Bearer ([A-Za-z0-9_-]{43})$/D', $header, $match)) return null;
        $tokenHash = $this->sessionHash($match[1]);
        $userId = $em->getConnection()->fetchOne(
            'SELECT owner_id FROM vault_extension_session WHERE token_hash = :hash AND expires_at > :now',
            ['hash' => $tokenHash, 'now' => time()]
        );
        $user = is_string($userId) ? $em->getRepository(User::class)->find($userId) : null;
        if (!$user || $user->isDisabled() || $user->needsPasswordChange() || in_array('ROLE_ADMIN', $user->getRoles(), true)) return null;
        if ($this->twoFactorEnabled && !$this->trusted->valid($user, 'extension', $request->headers->get('X-Datensis-Trusted-Device'))) return null;
        return $user;
    }

    private function entries(EntityManagerInterface $em, User $user): array
    {
        return array_map(static fn (VaultEntry $entry): array => [
            'id' => $entry->getId(),
            'payload' => json_decode($entry->getEncryptedPayload(), true),
            'updatedAt' => $entry->getUpdatedAt()->format(DATE_ATOM),
        ], $em->getRepository(VaultEntry::class)->findBy(['owner' => $user], ['updatedAt' => 'DESC'], 3000));
    }

    private function receivedShares(EntityManagerInterface $em, User $user): array
    {
        if (!$user->getSharingPrivateKey()) return [];
        $rows = $em->getConnection()->fetchAllAssociative(
            'SELECT s.id, s.encrypted_bundle, s.updated_at, u.email AS owner_email FROM vault_share s JOIN vault_user u ON u.id=s.owner_id WHERE s.recipient_id=:uid AND s.accepted_at IS NOT NULL AND s.revoked_at IS NULL AND s.declined_at IS NULL ORDER BY s.created_at DESC LIMIT 500',
            ['uid' => $user->getId()]
        );
        return array_map(static fn (array $row): array => [
            'id' => $row['id'], 'ownerEmail' => $row['owner_email'],
            'updatedAt' => $row['updated_at'],
            'encryptedBundle' => json_decode((string) $row['encrypted_bundle'], true),
        ], $rows);
    }

    private function stateData(EntityManagerInterface $em, User $user): array
    {
        return [
            'initialized' => $user->getVaultSalt() !== null && $user->getVaultCheck() !== null,
            'salt' => $user->getVaultSalt(),
            'check' => $user->getVaultCheck() ? json_decode($user->getVaultCheck(), true) : null,
            'kdfVersion' => $user->getVaultKdfVersion(),
            'entries' => $this->entries($em, $user),
            'sharingPrivateKey' => $user->getSharingPrivateKey() ? json_decode($user->getSharingPrivateKey(), true) : null,
            'receivedShares' => $this->receivedShares($em, $user),
        ];
    }

    #[Route('/session', name: 'app_ext_session', methods: ['POST'])]
    public function login(
        Request $request,
        EntityManagerInterface $em,
        UserPasswordHasherInterface $hasher,
        #[Target('vault_extension_login')] RateLimiterFactoryInterface $loginLimiter,
        #[Target('vault_email_otp_send')] RateLimiterFactoryInterface $sendLimiter,
        #[Target('vault_email_otp_verify')] RateLimiterFactoryInterface $verifyLimiter,
    ): JsonResponse {
        $host = $request->getHost();
        if (!$request->isSecure() && !in_array($host, ['localhost', '127.0.0.1'], true)) {
            return $this->respond(['error' => 'HTTPS obligatoire.'], 403);
        }
        $input = $this->input($request);
        $email = strtolower(trim((string) ($input['email'] ?? '')));
        $password = $input['password'] ?? null;
        if (strlen($email) > 180 || !is_string($password) || strlen($password) > 1024 || strlen($password) === 0) {
            return $this->respond(['error' => 'Identifiants incorrects.'], 401);
        }
        $remaining = $this->lockout->remaining($email);
        if ($remaining > 0) return $this->blocked($remaining);
        $ip = (string) $request->getClientIp();
        $identity = hash('sha256', $ip . '|' . $email);
        $limiter = $loginLimiter->create($identity);
        $attempt = $limiter->consume(1);
        if (!$attempt->isAccepted()) {
            $seconds = max(1, $attempt->getRetryAfter()->getTimestamp() - time());
            $response = $this->respond([
                'error' => 'Trop de tentatives de connexion. Réessayez après le délai indiqué.',
                'retryAfter' => $seconds,
            ], 429);
            $response->headers->set('Retry-After', (string) $seconds);
            return $response;
        }
        $user = $em->getRepository(User::class)->findOneBy(['email' => $email]);
        if (!$user instanceof User || !$hasher->isPasswordValid($user, $password)) {
            $remaining = $this->lockout->failure($email);
            if ($remaining > 0) return $this->blocked($remaining);
            return $this->respond(['error' => 'Identifiants incorrects.'], 401);
        }
        if ($user->isDisabled()) return $this->respond(['error' => 'Identifiants incorrects.'], 401);
        $remaining = $this->lockout->remaining($email);
        if ($remaining > 0) return $this->blocked($remaining);
        $this->lockout->success($email);
        if ($hasher->needsRehash($user)) {
            $user->setPasswordHash($hasher->hashPassword($user, $password));
            $em->flush();
        }
        if ($user->needsPasswordChange()) return $this->respond(['error' => 'Choisissez votre mot de passe personnel sur le site avant d’utiliser l’extension.'], 403);
        if (in_array('ROLE_ADMIN', $user->getRoles(), true)) return $this->respond(['error' => 'Un compte administrateur utilise exclusivement /admin.'], 403);
        // Le site utilise la session Symfony ; le panneau utilise une table de sessions
        // distincte. Le schema doit etre reellement present, meme si Doctrine indique
        // que la migration est deja executee.
        $conn = $em->getConnection();
        if (!$conn->createSchemaManager()->tablesExist(['vault_extension_session'])) {
            return $this->respond([
                'error' => 'La table des sessions de l’extension est absente. Exécutez php bin/console app:extension:doctor --repair.',
                'code' => 'EXTENSION_SCHEMA_MISSING',
            ], 503);
        }

        // Aucune donnee du coffre ni jeton de session avant le second facteur.
        $deviceToken = $input['trustedDevice'] ?? null;
        if ($this->twoFactorEnabled && !$this->trusted->valid($user, 'extension', $deviceToken)) {
            $challenge = $input['challenge'] ?? null;
            $code = $input['otp'] ?? null;
            if ($challenge === null && $code === null) {
                if (!$sendLimiter->create($user->getId())->consume(1)->isAccepted()) {
                    return $this->respond(['error' => 'Trop de demandes de code. Reessayez dans 15 minutes.'], 429);
                }
                $issued = EmailOtpCode::issue($user->getId(), time());
                $challenge = bin2hex(random_bytes(24));
                $hash = $this->trusted->challengeHash($user, $challenge, $issued['code']);
                $conn->executeStatement('DELETE FROM vault_extension_session WHERE expires_at <= :now', ['now' => time()]);
                $conn->insert('vault_extension_session', [
                    'id' => Uuid::v4()->toRfc4122(), 'owner_id' => $user->getId(),
                    'token_hash' => $hash, 'expires_at' => time() + 300,
                ]);
                try { $this->otpSender->send($user->getEmail(), $issued['code']); }
                catch (\Throwable) {
                    $conn->executeStatement('DELETE FROM vault_extension_session WHERE token_hash = :hash', ['hash' => $hash]);
                    return $this->respond(['error' => 'Envoi du code impossible. Verifiez la messagerie Brevo.'], 503);
                }
                $limiter->reset();
                return $this->respond(['otpRequired' => true, 'challenge' => $challenge]);
            }
            if (!$verifyLimiter->create($user->getId())->consume(1)->isAccepted()) {
                return $this->respond(['error' => 'Trop de tentatives de verification. Reessayez dans 15 minutes.'], 429);
            }
            if (!is_string($challenge) || !preg_match('/^[a-f0-9]{48}$/D', $challenge) || !is_string($code) || !preg_match('/^[0-9]{6}$/D', $code)) {
                return $this->respond(['error' => 'Code invalide.'], 403);
            }
            // La suppression conditionnelle garantit un usage unique, meme en concurrence.
            $consumed = $conn->executeStatement('DELETE FROM vault_extension_session WHERE owner_id = :uid AND token_hash = :hash AND expires_at > :now', [
                'uid' => $user->getId(), 'hash' => $this->trusted->challengeHash($user, $challenge, $code), 'now' => time(),
            ]);
            if ($consumed !== 1) return $this->respond(['error' => 'Code incorrect ou expire. Demandez un nouveau code.'], 403);
            $deviceToken = $this->trusted->issue($user, 'extension');
        }

        // Lire le coffre avant de delivrer un jeton : si une requete echoue,
        // aucune session orpheline n'est creee.
        $vaultState = $this->stateData($em, $user);
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $expires = time() + 900;
        if ($this->twoFactorEnabled) $expires = min($expires, (int) explode('.', $deviceToken, 2)[0]);
        $sessionHash = $this->sessionHash($token);
        $conn->transactional(static function ($transaction) use ($sessionHash, $expires, $user): void {
            $transaction->executeStatement('DELETE FROM vault_extension_session WHERE expires_at <= :now', ['now' => time()]);
            $transaction->insert('vault_extension_session', [
                'id' => Uuid::v4()->toRfc4122(),
                'owner_id' => $user->getId(),
                'token_hash' => $sessionHash,
                'expires_at' => $expires,
            ]);
        });
        // Une connexion reussie ne doit pas maintenir le compteur de tentatives sature.
        $limiter->reset();
        return $this->respond(['token' => $token, 'expiresAt' => $expires, 'state' => $vaultState, 'trustedDevice' => $this->twoFactorEnabled ? $deviceToken : null]);
    }

    #[Route('/state', name: 'app_ext_state', methods: ['GET'])]
    public function state(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Reconnectez-vous pour continuer.'], 401);
        $now = time();
        $token = substr((string) $request->headers->get('Authorization'), 7);
        $hash = $this->sessionHash($token);
        $expires = $now + 900;
        if ($this->twoFactorEnabled) $expires = min($expires, (int) explode('.', (string) $request->headers->get('X-Datensis-Trusted-Device'), 2)[0]);
        $conn = $em->getConnection();
        // Renouvellement glissant uniquement sur une session encore valide.
        $conn->executeStatement('UPDATE vault_extension_session SET expires_at = :expires WHERE token_hash = :hash AND owner_id = :uid AND expires_at > :now AND expires_at < :threshold', [
            'expires' => $expires, 'hash' => $hash, 'uid' => $user->getId(), 'now' => $now, 'threshold' => $now + 450,
        ]);
        $actual = $conn->fetchOne('SELECT expires_at FROM vault_extension_session WHERE token_hash = :hash AND owner_id = :uid AND expires_at > :now', ['hash' => $hash, 'uid' => $user->getId(), 'now' => $now]);
        if ($actual === false) return $this->respond(['error' => 'Reconnectez-vous pour continuer.'], 401);
        return $this->respond($this->stateData($em, $user) + ['expiresAt' => (int) $actual]);
    }

    #[Route('/initialize', name: 'app_ext_initialize', methods: ['POST'])]
    public function initialize(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $body = $this->input($request);
        $salt = $body['salt'] ?? null;
        $check = $this->envelope($body['check'] ?? null);
        $kdfVersion = $body['kdfVersion'] ?? 1;
        if (!is_string($salt) || strlen($salt) > 64 || strlen((string) base64_decode($salt, true)) !== 16 ||
            $check === null || !in_array($kdfVersion, [1, 2], true)) {
            return $this->respond(['error' => 'Initialisation invalide.'], 422);
        }
        $changed = $em->getConnection()->executeStatement(
            'UPDATE vault_user SET vault_salt = :salt, vault_check = :check, vault_kdf_version = :kdfVersion WHERE id = :id AND vault_salt IS NULL AND vault_check IS NULL',
            ['salt' => $salt, 'check' => $check, 'kdfVersion' => $kdfVersion, 'id' => $user->getId()]
        );
        return $changed === 1 ? $this->respond(['ok' => true], 201) : $this->respond(['error' => 'Coffre deja initialise.'], 409);
    }

    #[Route('/entries', name: 'app_ext_create', methods: ['POST'])]
    public function create(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        if (!$user->getVaultSalt()) return $this->respond(['error' => 'Initialisez le coffre.'], 409);
        $body = $this->input($request);
        $ciphertext = $this->envelope($body['payload'] ?? null);
        if ($ciphertext === null) return $this->respond(['error' => 'Donnees chiffrees invalides.'], 422);
        $entry = new VaultEntry(Uuid::v4()->toRfc4122(), $user, $ciphertext);
        $em->persist($entry);
        $em->flush();
        return $this->respond(['id' => $entry->getId(), 'updatedAt' => $entry->getUpdatedAt()->format(DATE_ATOM)], 201);
    }

    #[Route('/entries/{id}', name: 'app_ext_update', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['PUT'])]
    public function update(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $entry = $em->getRepository(VaultEntry::class)->findOneBy(['id' => $id, 'owner' => $user]);
        if (!$entry) return $this->respond(['error' => 'Element introuvable.'], 404);
        $body = $this->input($request);
        $ciphertext = $this->envelope($body['payload'] ?? null);
        if ($ciphertext === null) return $this->respond(['error' => 'Donnees chiffrees invalides.'], 422);
        $entry->replacePayload($ciphertext);
        $em->flush();
        return $this->respond(['ok' => true, 'updatedAt' => $entry->getUpdatedAt()->format(DATE_ATOM)]);
    }

    #[Route('/entries/{id}', name: 'app_ext_delete', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['DELETE'])]
    public function delete(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $entry = $em->getRepository(VaultEntry::class)->findOneBy(['id' => $id, 'owner' => $user]);
        if (!$entry) return $this->respond(['error' => 'Element introuvable.'], 404);
        $em->remove($entry);
        $em->flush();
        return $this->respond(['ok' => true]);
    }

    #[Route('/sends', name: 'app_ext_sends', methods: ['GET'])]
    public function sends(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $sends = $em->getRepository(SecureSend::class)->findBy(['owner' => $user], ['createdAt' => 'DESC'], 1000);
        return $this->respond(['sends' => array_map(static fn (SecureSend $s) => [
            'id' => $s->getId(), 'kind' => $s->getKind(),
            'ownerPayload' => json_decode($s->getOwnerPayload(), true),
            'expiresAt' => $s->getExpiresAt()->format(DATE_ATOM),
            'views' => $s->getViews(), 'maxViews' => $s->getMaxViews(),
            'disabled' => $s->isDisabled(),
        ], $sends)]);
    }

    #[Route('/sends', name: 'app_ext_send_create', methods: ['POST'])]
    public function createSend(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $body = $this->input($request);
        $token = $body['token'] ?? null;
        $hours = $body['expireHours'] ?? null;
        $max = $body['maxViews'] ?? null;
        $password = $body['password'] ?? null;
        $payload = $this->envelope($body['payload'] ?? null);
        $ownerPayload = $this->envelope($body['ownerPayload'] ?? null);
        if (!is_string($token) || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $token) ||
            !in_array($hours, [1,24,168,720], true) ||
            ($max !== null && (!is_int($max) || $max < 1 || $max > 1000)) ||
            ($password !== null && (!is_string($password) || strlen($password) < 8 || strlen($password) > 72)) ||
            $payload === null || $ownerPayload === null) {
            return $this->respond(['error' => 'Send invalide.'], 422);
        }
        $send = new SecureSend(
            Uuid::v4()->toRfc4122(), $user, hash('sha256', $token), 'text',
            $payload, $ownerPayload, $password ? password_hash($password, PASSWORD_DEFAULT) : null,
            (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->modify('+' . $hours . ' hours'), $max
        );
        $em->persist($send);
        $em->flush();
        return $this->respond(['id' => $send->getId()], 201);
    }

    #[Route('/sends/{id}', name: 'app_ext_send_toggle', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['PATCH'])]
    public function toggleSend(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $send = $em->getRepository(SecureSend::class)->findOneBy(['id' => $id, 'owner' => $user]);
        if (!$send) return $this->respond(['error' => 'Send introuvable.'], 404);
        $body = $this->input($request);
        if (!is_bool($body['disabled'] ?? null)) return $this->respond(['error' => 'Option invalide.'], 422);
        $send->setDisabled($body['disabled']);
        $em->flush();
        return $this->respond(['ok' => true]);
    }

    #[Route('/sends/{id}', name: 'app_ext_send_delete', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['DELETE'])]
    public function deleteSend(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        $user = $this->account($request, $em);
        if (!$user) return $this->respond(['error' => 'Session expiree.'], 401);
        $send = $em->getRepository(SecureSend::class)->findOneBy(['id' => $id, 'owner' => $user]);
        if (!$send) return $this->respond(['error' => 'Send introuvable.'], 404);
        $em->remove($send);
        $em->flush();
        return $this->respond(['ok' => true]);
    }

    #[Route('/logout', name: 'app_ext_logout', methods: ['POST'])]
    public function logout(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $header = (string) $request->headers->get('Authorization', '');
        if (preg_match('/^Bearer ([A-Za-z0-9_-]{43})$/D', $header, $parts)) {
            $em->getConnection()->executeStatement('DELETE FROM vault_extension_session WHERE token_hash = :hash', ['hash' => $this->sessionHash($parts[1])]);
        }
        return $this->respond(['ok' => true]);
    }
}
