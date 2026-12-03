<?php
declare(strict_types=1);
namespace App\Security;

use App\Entity\User;
use Doctrine\DBAL\Connection;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/** Optional second factor. No custom signature or attestation verification. */
final class PasskeyService
{
    private const PENDING = 'safe_passkey_pending';
    public function __construct(private readonly Connection $db,
        #[Autowire('%env(bool:SAFE_PASSKEY_ENABLED)%')] private readonly bool $enabled,
        #[Autowire('%env(SAFE_PASSKEY_ORIGIN)%')] private readonly string $origin) {}

    public function available(): bool
    {
        return $this->enabled && class_exists(WebauthnSerializerFactory::class)
            && class_exists(CredentialRecord::class)
            && preg_match('~\Ahttps://[a-z0-9.-]+(?::[0-9]{1,5})?\z~D', $this->origin) === 1;
    }

    /** Exact public origin, including non-default port if configured. */
    public function matchesOrigin(string $origin): bool
    {
        return $this->available() && hash_equals($this->origin, $origin);
    }

    /** Local library smoke check; not a real authenticator ceremony. */
    public function checkReadiness(): void
    {
        $host = $this->host();
        $serializer = $this->serializer();
        $factory = new CeremonyStepManagerFactory();
        AuthenticatorAttestationResponseValidator::create($factory->creationCeremony());
        AuthenticatorAssertionResponseValidator::create($factory->requestCeremony());
        $challenge = random_bytes(32);
        $options = PublicKeyCredentialRequestOptions::create($challenge, rpId: $host, userVerification: 'required', timeout: 120000);
        $copy = $serializer->deserialize($serializer->serialize($options, 'json'), PublicKeyCredentialRequestOptions::class, 'json');
        if (!$copy instanceof PublicKeyCredentialRequestOptions || !hash_equals($challenge, $copy->challenge)) throw new \RuntimeException('Challenge roundtrip failed');
        $this->db->fetchOne('SELECT COUNT(*) FROM vault_passkey');
    }

    private function host(): string
    {
        if (!$this->available()) throw new \RuntimeException('Passkeys unavailable');
        return (string)parse_url($this->origin, PHP_URL_HOST);
    }

    private function serializer(): object
    {
        $manager = AttestationStatementSupportManager::create();
        $manager->add(NoneAttestationStatementSupport::create());
        return (new WebauthnSerializerFactory($manager))->create();
    }

    public function listing(User $user): array
    {
        return $this->db->fetchAllAssociative('SELECT id, created_at FROM vault_passkey WHERE owner_id=:owner ORDER BY created_at', ['owner'=>$user->getId()]);
    }

    public function revoke(User $user, string $id): bool
    {
        return $this->db->executeStatement('DELETE FROM vault_passkey WHERE id=:id AND owner_id=:owner', ['id'=>$id,'owner'=>$user->getId()]) === 1;
    }

    public function options(User $user, SessionInterface $session, bool $registration): array
    {
        $host = $this->host();
        $serializer = $this->serializer();
        $rows = $this->db->fetchAllAssociative('SELECT credential_record FROM vault_passkey WHERE owner_id=:owner', ['owner'=>$user->getId()]);
        $descriptors = [];
        foreach ($rows as $row) {
            $record = $serializer->deserialize($row['credential_record'], CredentialRecord::class, 'json');
            if (!hash_equals($user->getId(), $record->userHandle)) throw new \RuntimeException('Credential owner mismatch');
            $descriptors[] = $record->getPublicKeyCredentialDescriptor();
        }
        if ($registration && count($descriptors) >= 10) throw new \RuntimeException('Credential limit');
        if (!$registration && !$descriptors) throw new \RuntimeException('No credential');
        $options = $registration
            ? PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create('Datensis Safe', $host),
                PublicKeyCredentialUserEntity::create($user->getEmail(), $user->getId(), $user->getEmail()),
                random_bytes(32),
                pubKeyCredParams: [PublicKeyCredentialParameters::create('public-key', -7), PublicKeyCredentialParameters::create('public-key', -257)],
                authenticatorSelection: AuthenticatorSelectionCriteria::create(userVerification: 'required', residentKey: 'preferred'),
                attestation: 'none', excludeCredentials: $descriptors, timeout: 120000)
            : PublicKeyCredentialRequestOptions::create(random_bytes(32), rpId: $host, allowCredentials: $descriptors, userVerification: 'required', timeout: 120000);
        $json = $serializer->serialize($options, 'json');
        $session->set(self::PENDING, ['owner'=>$user->getId(), 'registration'=>$registration, 'expires'=>time()+120, 'options'=>$json]);
        return json_decode($json, true, 32, JSON_THROW_ON_ERROR);
    }

    public function finish(User $user, SessionInterface $session, string $json, bool $registration): void
    {
        $host = $this->host();
        $pending = $session->remove(self::PENDING);
        if (!is_array($pending) || ($pending['owner'] ?? null) !== $user->getId() || ($pending['registration'] ?? null) !== $registration || ($pending['expires'] ?? 0) < time() || strlen($json) > 131072) throw new \RuntimeException('Invalid challenge');
        // Require the exact configured origin in addition to the library ceremony checks.
        $raw = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        $encoded = $raw['response']['clientDataJSON'] ?? null;
        if (!is_string($encoded) || !preg_match('/\A[A-Za-z0-9_-]+\z/D', $encoded)) throw new \RuntimeException('Invalid client data');
        $bytes = base64_decode(strtr($encoded, '-_', '+/'), true);
        if ($bytes === false) throw new \RuntimeException('Invalid client data');
        $client = json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
        if (($client['origin'] ?? null) !== $this->origin || ($client['crossOrigin'] ?? false) !== false || isset($client['topOrigin'])) throw new \RuntimeException('Invalid origin');
        $serializer = $this->serializer();
        $credential = $serializer->deserialize($json, PublicKeyCredential::class, 'json');
        $factory = new CeremonyStepManagerFactory();
        $id = hash('sha256', $credential->rawId);
        if ($registration) {
            if (!$credential->response instanceof AuthenticatorAttestationResponse || count($this->listing($user)) >= 10) throw new \RuntimeException('Invalid registration');
            $options = $serializer->deserialize($pending['options'], PublicKeyCredentialCreationOptions::class, 'json');
            $record = AuthenticatorAttestationResponseValidator::create($factory->creationCeremony())->check($credential->response, $options, $host);
            if (!hash_equals($user->getId(), $record->userHandle) || !hash_equals($credential->rawId, $record->publicKeyCredentialId)) throw new \RuntimeException('Credential mismatch');
            $this->db->insert('vault_passkey', ['id'=>$id, 'owner_id'=>$user->getId(), 'credential_record'=>$serializer->serialize($record,'json'), 'version'=>0, 'created_at'=>gmdate('Y-m-d H:i:s')]);
            return;
        }
        if (!$credential->response instanceof AuthenticatorAssertionResponse) throw new \RuntimeException('Invalid assertion');
        $row = $this->db->fetchAssociative('SELECT credential_record, version FROM vault_passkey WHERE id=:id AND owner_id=:owner', ['id'=>$id,'owner'=>$user->getId()]);
        if (!$row) throw new \RuntimeException('Unknown credential');
        $record = $serializer->deserialize($row['credential_record'], CredentialRecord::class, 'json');
        if (!hash_equals($user->getId(), $record->userHandle) || !hash_equals($credential->rawId, $record->publicKeyCredentialId)) throw new \RuntimeException('Credential mismatch');
        $options = $serializer->deserialize($pending['options'], PublicKeyCredentialRequestOptions::class, 'json');
        $record = AuthenticatorAssertionResponseValidator::create($factory->requestCeremony())->check($record, $credential->response, $options, $host, $user->getId());
        if ($this->db->executeStatement('UPDATE vault_passkey SET credential_record=:record, version=version+1 WHERE id=:id AND owner_id=:owner AND version=:version', ['record'=>$serializer->serialize($record,'json'),'id'=>$id,'owner'=>$user->getId(),'version'=>$row['version']]) !== 1) throw new \RuntimeException('Concurrent credential change');
    }
}
