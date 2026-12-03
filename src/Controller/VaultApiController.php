<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\User;
use App\Entity\VaultEntry;
use App\Entity\VaultInvitation;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Uid\Uuid;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

#[Route('/api/vault')]
final class VaultApiController extends AbstractController
{
    private function currentUser(): User
    {
        $user = $this->getUser();
        if (!$user instanceof User) {
            throw $this->createAccessDeniedException();
        }
        return $user;
    }

    private function respond(array $data, int $status = 200): JsonResponse
    {
        $response = new JsonResponse($data, $status);
        $response->headers->set('Cache-Control', 'no-store, private');
        return $response;
    }

    private function verifyMutation(Request $request): bool
    {
        return $this->isCsrfTokenValid('vault_api', (string) $request->headers->get('X-CSRF-Token', ''));
    }

    private function jsonBody(Request $request): ?array
    {
        if (strlen($request->getContent()) > 40_000) {
            return null;
        }
        try {
            $value = json_decode($request->getContent(), true, 16, JSON_THROW_ON_ERROR);
            return is_array($value) ? $value : null;
        } catch (\JsonException) {
            return null;
        }
    }

    private function cleanEnvelope(mixed $payload): ?string
    {
        if (!is_array($payload) || ($payload['v'] ?? null) !== 1 ||
            !is_string($payload['iv'] ?? null) || !is_string($payload['data'] ?? null)) {
            return null;
        }

        $iv = base64_decode($payload['iv'], true);
        $ciphertext = base64_decode($payload['data'], true);
        if ($iv === false || strlen($iv) !== 12 || $ciphertext === false ||
            strlen($ciphertext) < 16 || strlen($ciphertext) > 30000) {
            return null;
        }

        return json_encode(['v' => 1, 'iv' => $payload['iv'], 'data' => $payload['data']], JSON_THROW_ON_ERROR);
    }

    /** Fournit un CSRF actuel et l'identité de la session avant toute modification chiffrée. */
    #[Route('/csrf', name: 'app_vault_csrf', methods: ['GET'])]
    public function csrf(CsrfTokenManagerInterface $csrf): JsonResponse
    {
        return $this->respond([
            'csrfToken' => (string) $csrf->getToken('vault_api')->getValue(),
            'accountId' => $this->currentUser()->getId(),
            'accountEmail' => mb_strtolower($this->currentUser()->getEmail()),
            'vaultSalt' => $this->currentUser()->getVaultSalt(),
        ]);
    }

    #[Route('/state', name: 'app_vault_state', methods: ['GET'])]
    public function state(EntityManagerInterface $em): JsonResponse
    {
        $user = $this->currentUser();
        $entries = $em->getRepository(VaultEntry::class)->findBy(['owner' => $user], ['updatedAt' => 'DESC'], 3000);

        return $this->respond([
            'initialized' => $user->getVaultSalt() !== null && $user->getVaultCheck() !== null,
            'salt' => $user->getVaultSalt(),
            'check' => $user->getVaultCheck() ? json_decode($user->getVaultCheck(), true) : null,
            'kdfVersion' => $user->getVaultKdfVersion(),
            'sharingPrivateKey' => $user->getSharingPrivateKey() ? json_decode($user->getSharingPrivateKey(), true) : null,
            'invitations' => array_map(static fn (VaultInvitation $i) => ['id'=>$i->getId(),'encryptedPrivateKey'=>json_decode($i->getEncryptedPrivateKey(),true)],
                $em->getRepository(VaultInvitation::class)->findBy(['owner'=>$user])),
            'entries' => array_map(static fn (VaultEntry $item) => [
                'id' => $item->getId(),
                'payload' => json_decode($item->getEncryptedPayload(), true),
                'createdAt' => $item->getCreatedAt()->format(DATE_ATOM),
                'updatedAt' => $item->getUpdatedAt()->format(DATE_ATOM),
            ], $entries),
        ]);
    }

    #[Route('/initialize', name: 'app_vault_initialize', methods: ['POST'])]
    public function initialize(Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) {
            return $this->respond(['error' => 'Jeton de protection invalide.'], 403);
        }
        $body = $this->jsonBody($request);
        $salt = $body['salt'] ?? null;
        $check = $this->cleanEnvelope($body['check'] ?? null);
        $kdfVersion = $body['kdfVersion'] ?? null;
        if (!is_string($salt) || strlen($salt) > 64 || strlen((string) base64_decode($salt, true)) !== 16 ||
            $check === null || $kdfVersion !== 2) {
            return $this->respond(['error' => 'Initialisation invalide.'], 422);
        }
        $user = $this->currentUser();
        if ($user->getVaultSalt() !== null || $user->getVaultCheck() !== null) {
            return $this->respond(['error' => 'Le coffre est deja initialise.'], 409);
        }
        // Mise a jour atomique pour interdire deux initialisations concurrentes.
        $changed = $em->getConnection()->executeStatement(
            'UPDATE vault_user SET vault_salt = :salt, vault_check = :check, vault_kdf_version = :kdfVersion WHERE id = :id AND vault_salt IS NULL AND vault_check IS NULL',
            ['salt' => $salt, 'check' => $check, 'kdfVersion' => $kdfVersion, 'id' => $user->getId()]
        );
        if ($changed !== 1) {
            return $this->respond(['error' => 'Le coffre est deja initialise.'], 409);
        }
        $user->initializeVault($salt,$check,$kdfVersion);
        $request->getSession()->set(\App\EventSubscriber\VaultEpochSubscriber::SESSION_KEY, ['id'=>$user->getId(),'salt'=>$salt]);
        return $this->respond(['ok' => true], 201);
    }

    /** The old online endpoint cannot ensure exclusive access to all ciphertext writers. */
    #[Route('/rekey', name: 'app_vault_rekey', methods: ['POST'])]
    public function rekey(): JsonResponse
    {
        return $this->respond(['error'=>'Utilisez la rotation hors ligne en maintenance.'], 409);
    }

    #[Route('/entries', name: 'app_vault_entry_create', methods: ['POST'])]
    public function create(Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) {
            return $this->respond(['error' => 'Jeton de protection invalide.'], 403);
        }
        $user = $this->currentUser();
        if ($user->getVaultSalt() === null) {
            return $this->respond(['error' => 'Initialisez le coffre.'], 409);
        }
        $body = $this->jsonBody($request);
        $envelope = $this->cleanEnvelope($body['payload'] ?? null);
        if ($envelope === null) {
            return $this->respond(['error' => 'Donnees chiffrees invalides.'], 422);
        }
        $entry = new VaultEntry(Uuid::v4()->toRfc4122(), $user, $envelope);
        $em->persist($entry);
        $em->flush();
        return $this->respond(['ok' => true, 'id' => $entry->getId(), 'updatedAt' => $entry->getUpdatedAt()->format(DATE_ATOM)], 201);
    }

    #[Route('/entries/{id}', name: 'app_vault_entry_update', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['PUT'])]
    public function update(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) {
            return $this->respond(['error' => 'Jeton de protection invalide.'], 403);
        }
        $entry = $em->getRepository(VaultEntry::class)->findOneBy(['id' => $id, 'owner' => $this->currentUser()]);
        if ($entry === null) {
            return $this->respond(['error' => 'Element introuvable.'], 404);
        }
        $body = $this->jsonBody($request);
        $envelope = $this->cleanEnvelope($body['payload'] ?? null);
        if ($envelope === null) {
            return $this->respond(['error' => 'Donnees chiffrees invalides.'], 422);
        }
        $entry->replacePayload($envelope);
        $em->flush();
        return $this->respond(['ok' => true, 'updatedAt' => $entry->getUpdatedAt()->format(DATE_ATOM)]);
    }

    #[Route('/entries/{id}', name: 'app_vault_entry_delete', requirements: ['id' => '[0-9a-fA-F-]{36}'], methods: ['DELETE'])]
    public function delete(string $id, Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) {
            return $this->respond(['error' => 'Jeton de protection invalide.'], 403);
        }
        $entry = $em->getRepository(VaultEntry::class)->findOneBy(['id' => $id, 'owner' => $this->currentUser()]);
        if ($entry === null) {
            return $this->respond(['error' => 'Element introuvable.'], 404);
        }
        $em->remove($entry);
        $em->flush();
        return $this->respond(['ok' => true]);
    }
}
