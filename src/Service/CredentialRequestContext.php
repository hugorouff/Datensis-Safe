<?php

declare(strict_types=1);
namespace App\Service;
use App\Entity\CredentialRequest;
use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\HttpFoundation\Request;

final class CredentialRequestContext
{
    public function __construct(private readonly EntityManagerInterface $em) {}
    public function current(Request $r): ?CredentialRequest
    {
        $hash = $r->getSession()->get('ds_credential_request');
        if (!is_string($hash) || !preg_match('/^[a-f0-9]{64}$/D', $hash)) return null;
        $invite = $this->em->getRepository(CredentialRequest::class)->findOneBy(['tokenHash'=>$hash]);
        return $invite && $invite->usable() ? $invite : null;
    }
    /** External clients cannot browse the global directory. Their contacts are explicit invitations or prior shares. */
    public function canShareWith(User $from, User $to): bool
    {
        if (!$from->isInvitedClient()) return true;
        return (bool)$this->em->getConnection()->fetchOne(
            "SELECT COUNT(*) FROM vault_credential_request WHERE client_email=:email AND recipient_id=:recipient AND revoked_at IS NULL AND (completed_at IS NOT NULL OR expires_at>:now)",
            ['email'=>$from->getEmail(),'recipient'=>$to->getId(),'now'=>gmdate('Y-m-d H:i:s')]
        );
    }
}
