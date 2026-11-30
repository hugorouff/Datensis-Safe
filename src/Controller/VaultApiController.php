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

    private function cleanEnvelope(mixed $payload, int $maxBytes = 30000): ?string
    {
        if (!is_array($payload) || ($payload['v'] ?? null) !== 1 ||
            !is_string($payload['iv'] ?? null) || !is_string($payload['data'] ?? null)) {
            return null;
        }

        $iv = base64_decode($payload['iv'], true);
        $ciphertext = base64_decode($payload['data'], true);
        if ($iv === false || strlen($iv) !== 12 || $ciphertext === false ||
            strlen($ciphertext) < 16 || strlen($ciphertext) > $maxBytes) {
            return null;
        }

        return json_encode(['v' => 1, 'iv' => $payload['iv'], 'data' => $payload['data']], JSON_THROW_ON_ERROR);
    }

    private function recoveryEnvelope(mixed $value): ?string
    {
        $clean=$this->cleanEnvelope($value);
        if ($clean===null || strlen((string)base64_decode($value['data'],true))!==48) return null;
        return $clean;
    }

    private function revision(User $user): string
    {
        return hash('sha256', ($user->getVaultCheck()??'')."\0".($user->getVaultRecoveryEnvelope()??''));
    }

    /** Mise a jour conditionnelle : ne jamais remplacer une enveloppe issue d'une autre version du coffre. */
    private function recoveryCondition(User $user): array
    {
        $old=$user->getVaultRecoveryEnvelope();
        return [$old===null ? 'vault_recovery_envelope IS NULL' : 'vault_recovery_envelope=:oldRecovery',
            $old===null ? [] : ['oldRecovery'=>$old]];
    }

    #[Route('/recovery', name: 'app_vault_recovery_save', methods: ['POST'])]
    public function saveRecovery(Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) return $this->respond(['error'=>'CSRF invalide.'],403);
        $user=$this->currentUser();
        $body=$this->jsonBody($request);
        $envelope=$this->recoveryEnvelope($body['envelope']??null);
        if ($user->getVaultCheck()===null || $envelope===null) return $this->respond(['error'=>'Récupération invalide.'],422);
        if (($body['revision']??null)!==$this->revision($user)) return $this->respond(['error'=>'Le coffre a changé. Rechargez la page.'],409);
        [$condition,$params]=$this->recoveryCondition($user);
        $changed=$em->getConnection()->executeStatement('UPDATE vault_user SET vault_recovery_envelope=:envelope WHERE id=:id AND vault_check=:oldCheck AND '.$condition,
            $params+['envelope'=>$envelope,'id'=>$user->getId(),'oldCheck'=>$user->getVaultCheck()]);
        if ($changed!==1) return $this->respond(['error'=>'Le coffre a changé. Rechargez la page.'],409);
        $user->setVaultRecoveryEnvelope($envelope);
        return $this->respond(['ok'=>true,'revision'=>$this->revision($user)]);
    }

    /** Fournit un CSRF actuel et l'identité de la session avant toute modification chiffrée. */
    #[Route('/csrf', name: 'app_vault_csrf', methods: ['GET'])]
    public function csrf(CsrfTokenManagerInterface $csrf): JsonResponse
    {
        return $this->respond([
            'csrfToken' => (string) $csrf->getToken('vault_api')->getValue(),
            'accountId' => $this->currentUser()->getId(),
            'accountEmail' => mb_strtolower($this->currentUser()->getEmail()),
        ]);
    }

    #[Route('/state', name: 'app_vault_state', methods: ['GET'])]
    public function state(EntityManagerInterface $em, Request $request): JsonResponse
    {
        $user = $this->currentUser();
        $entries = $em->getRepository(VaultEntry::class)->findBy(['owner' => $user], ['updatedAt' => 'DESC'], 3000);

        return $this->respond([
            'accountId' => $user->getId(),
            'revision' => $this->revision($user),
            'recoveryEnvelope' => $user->getVaultRecoveryEnvelope() ? json_decode($user->getVaultRecoveryEnvelope(),true) : null,
            'initialized' => $user->getVaultSalt() !== null && $user->getVaultCheck() !== null,
            'salt' => $user->getVaultSalt(),
            'check' => $user->getVaultCheck() ? json_decode($user->getVaultCheck(), true) : null,
            'kdfVersion' => $user->getVaultKdfVersion(),
            'sharingPrivateKey' => $user->getSharingPrivateKey() ? json_decode($user->getSharingPrivateKey(), true) : null,
            'invitations' => array_map(static fn (VaultInvitation $i) => ['id'=>$i->getId(),'encryptedPrivateKey'=>json_decode($i->getEncryptedPrivateKey(),true)],
                $em->getRepository(VaultInvitation::class)->findBy(['owner'=>$user])),
            'outgoingShareMetadata' => $request->query->get('conversion')==='1' ? array_map(static fn(array $row)=>['id'=>$row['id'],'ownerMetadata'=>json_decode($row['owner_metadata'],true)],
                $em->getConnection()->fetchAllAssociative('SELECT id, owner_metadata FROM vault_share WHERE owner_id=:id ORDER BY id LIMIT 3000',['id'=>$user->getId()])) : [],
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
        $kdfVersion = $body['kdfVersion'] ?? 1;
        if (!is_string($salt) || strlen($salt) > 64 || strlen((string) base64_decode($salt, true)) !== 16 ||
            $check === null || !in_array($kdfVersion, [1, 2], true)) {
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
        return $this->respond(['ok' => true], 201);
    }

    /** Conversion des anciens coffres vers le mot de passe unique, atomique et sans decryptage serveur. */
    #[Route('/rekey', name: 'app_vault_rekey', methods: ['POST'])]
    public function rekey(Request $request, EntityManagerInterface $em): JsonResponse
    {
        if (!$this->verifyMutation($request)) return $this->respond(['error'=>'CSRF invalide.'], 403);
        $raw = $request->getContent();
        if (strlen($raw) > 10_000_000) return $this->respond(['error'=>'Taille de sauvegarde depassee.'],413);
        try { $body = json_decode($raw, true, 10, JSON_THROW_ON_ERROR); }
        catch (\Throwable) { return $this->respond(['error'=>'JSON invalide.'],422); }
        if (!is_array($body)) return $this->respond(['error'=>'Corps invalide.'],422);
        $salt=$body['salt']??null;
        $check=$this->cleanEnvelope($body['check']??null);
        $entries=$body['entries']??null;
        $sends=$body['sends']??null;
        $invitations=$body['invitations']??null;
        $sharingPrivateKey=$body['sharingPrivateKey']??null;
        $outgoingShares=$body['outgoingShares']??null;
        $newRecovery=($body['recoveryEnvelope']??null)===null ? null : $this->recoveryEnvelope($body['recoveryEnvelope']);
        $kdfVersion=$body['kdfVersion']??1;
        if (!is_string($salt) || strlen($salt)>64 || strlen((string)base64_decode($salt,true))!==16 ||
            $check===null || !is_array($entries) || !is_array($sends) || !is_array($invitations) || !is_array($outgoingShares) ||
            (($body['recoveryEnvelope']??null)!==null && $newRecovery===null) ||
            !in_array($kdfVersion,[1,2],true) ||
            count($entries)>3000 || count($sends)>1000 || count($invitations)>500 || count($outgoingShares)>3000) return $this->respond(['error'=>'Conversion invalide.'],422);
        $user=$this->currentUser();
        if ($user->getVaultCheck()===null || ($body['revision']??null)!==$this->revision($user)) return $this->respond(['error'=>'Le coffre a changé. Rechargez avant la conversion.'],409);
        if ($newRecovery!==null && $user->getVaultRecoveryEnvelope()===null) return $this->respond(['error'=>'Aucune récupération active.'],409);
        // Inclure la cle privee de partage dans toute conversion de mot de passe.
        $currentSharingKey=$user->getSharingPrivateKey();
        $previousPrivate=$body['previousSharingPrivateKey']??null;
        if (($currentSharingKey===null && ($previousPrivate!==null || $sharingPrivateKey!==null)) || ($currentSharingKey!==null && $this->cleanEnvelope(json_decode($currentSharingKey,true))!==$this->cleanEnvelope($previousPrivate))) return $this->respond(['error'=>'La clé privée a changé. Rechargez avant la conversion.'],409);
        $newSharingKey=$currentSharingKey===null ? null : $this->cleanEnvelope($sharingPrivateKey);
        if ($currentSharingKey!==null && $newSharingKey===null) return $this->respond(['error'=>'La cle privee de partage doit etre rechiffree.'],422);
        $id=$user->getId();
        $conn=$em->getConnection();
        // Toutes les lignes possedees par l'utilisateur doivent etre présentes et rechiffrees.
        // Les enveloppes destinees aux autres comptes et la cle publique RSA ne changent jamais.
        $groups=[
            ['vault_entry','encrypted_payload','payload',$entries,30000],
            ['secure_send','owner_payload','ownerPayload',$sends,32000],
            ['vault_invitation','encrypted_private_key','encryptedPrivateKey',$invitations,30000],
            ['vault_share','owner_metadata','ownerMetadata',$outgoingShares,30000],
        ];
        $converted=[];
        foreach($groups as [$table,$column,$field,$rows,$maxBytes]) {
            $map=[];
            foreach($rows as $row) {
                if (!is_array($row)) return $this->respond(['error'=>'Enveloppe de conversion invalide.'],422);
                $rowId=$row['id']??null;
                $new=$this->cleanEnvelope($row[$field]??null,$maxBytes);
                $old=$this->cleanEnvelope($row['previous']??null,$maxBytes);
                if (!is_string($rowId)||isset($map[$rowId])||$new===null||$old===null) return $this->respond(['error'=>'Enveloppe de conversion invalide.'],422);
                $map[$rowId]=[$old,$new];
            }
            $converted[]=[$table,$column,$map,$maxBytes];
        }
        [$condition,$params]=$this->recoveryCondition($user);
        $privateCondition=$currentSharingKey===null?'sharing_private_key IS NULL':'sharing_private_key=:oldPrivate';
        if ($currentSharingKey!==null) $params['oldPrivate']=$currentSharingKey;
        $conn->beginTransaction();
        try {
            // Compare-and-swap du coffre dans la transaction avant toute ecriture d'element.
            $changed=$conn->executeStatement('UPDATE vault_user SET vault_salt=:salt,vault_check=:check,vault_kdf_version=:kdfVersion,vault_recovery_envelope=:recovery,sharing_private_key=:priv WHERE id=:id AND vault_check=:oldCheck AND '.$condition.' AND '.$privateCondition,
                $params+['salt'=>$salt,'check'=>$check,'kdfVersion'=>$kdfVersion,'recovery'=>$newRecovery,'priv'=>$newSharingKey,'id'=>$id,'oldCheck'=>$user->getVaultCheck()]);
            if ($changed!==1) { $conn->rollBack(); return $this->respond(['error'=>'Le coffre a changé. Rechargez avant la conversion.'],409); }
            foreach($converted as [$table,$column,$map,$maxBytes]) {
                $stored=$conn->fetchAllAssociative('SELECT id, '.$column.' AS payload FROM '.$table.' WHERE owner_id=:owner',['owner'=>$id]);
                if (count($stored)!==count($map)) { $conn->rollBack(); return $this->respond(['error'=>'Le contenu du coffre a changé. Rechargez avant la conversion.'],409); }
                foreach($stored as $row) {
                    $rowId=$row['id'];
                    if (!isset($map[$rowId]) || $this->cleanEnvelope(json_decode($row['payload'],true),$maxBytes)!==$map[$rowId][0]) {
                        $conn->rollBack(); return $this->respond(['error'=>'Une donnée a changé. Rechargez avant la conversion.'],409);
                    }
                    $changed=$conn->executeStatement('UPDATE '.$table.' SET '.$column.'=:payload WHERE id=:id AND owner_id=:owner AND '.$column.'=:previous',
                        ['payload'=>$map[$rowId][1],'id'=>$rowId,'owner'=>$id,'previous'=>$row['payload']]);
                    if ($changed!==1) { $conn->rollBack(); return $this->respond(['error'=>'Une donnée a changé. Rechargez avant la conversion.'],409); }
                }
            }
            // Les sessions de l'extension detiennent potentiellement l'ancienne cle.
            $conn->executeStatement('DELETE FROM vault_extension_session WHERE owner_id=:owner',['owner'=>$id]);
            $conn->commit();
        } catch (\Throwable $e) { $conn->rollBack(); throw $e; }
        $user->replaceVaultMetadata($salt,$check,$kdfVersion);
        $user->setVaultRecoveryEnvelope($newRecovery);
        if ($newSharingKey!==null) $user->replaceSharingPrivateKey($newSharingKey);
        return $this->respond(['ok'=>true]);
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
