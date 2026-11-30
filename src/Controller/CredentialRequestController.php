<?php

declare(strict_types=1);
namespace App\Controller;

use App\Entity\CredentialRequest;
use App\Entity\User;
use App\Service\CredentialRequestContext;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\{JsonResponse, Request, Response};
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Uid\Uuid;

final class CredentialRequestController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $em,
        private readonly CredentialRequestContext $context,
        #[Autowire('%env(DEFAULT_URI)%')] private readonly string $baseUri,
        #[Autowire('%env(MAILER_DSN)%')] private readonly string $mailerDsn,
        #[Autowire('%env(default:app.default_mailer_from:MAILER_FROM)%')] private readonly string $from,
    ) {}
    private function me(): User
    {
        $user = $this->getUser();
        if (!$user instanceof User || $user->isDisabled() || $this->isGranted('ROLE_ADMIN')) throw $this->createAccessDeniedException();
        return $user;
    }
    private function csrf(Request $r): bool { return $this->isCsrfTokenValid('vault_api', (string)$r->headers->get('X-CSRF-Token')); }
    private function secure(Request $r): bool { return $r->isSecure() || in_array($r->getHost(), ['localhost','127.0.0.1','::1'], true); }
    private function now(): \DateTimeImmutable { return new \DateTimeImmutable('now', new \DateTimeZone('UTC')); }
    private function token(): string { return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='); }
    private function link(string $token): string
    {
        $base = rtrim($this->baseUri, '/');
        $p = parse_url($base);
        if (!is_array($p) || !isset($p['host']) || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment']) || !in_array($p['path'] ?? '', ['', '/'], true)
            || (($p['scheme'] ?? '') !== 'https' && !(($p['scheme'] ?? '') === 'http' && in_array($p['host'], ['127.0.0.1','localhost','[::1]'], true)))) {
            throw new \RuntimeException('DEFAULT_URI doit contenir l’adresse HTTPS publique de Datensis Safe.');
        }
        return $base.'/invitation/'.$token;
    }
    private function info(CredentialRequest $i): array
    {
        return ['id'=>$i->id,'title'=>$i->title,'clientEmail'=>$i->clientEmail,'senderEmail'=>$i->sender->getEmail(), 'recipientEmail'=>$i->recipient->getEmail(),
            'expiresAt'=>$i->expiresAt->format(DATE_ATOM),'sentAt'=>$i->sentAt?->format(DATE_ATOM),
            'status'=>$i->completedAt?'completed':($i->revokedAt?'revoked':($i->usable()?'open':'expired'))];
    }
    #[Route('/invitation/{token}', name:'ds_credential_request_open', requirements:['token'=>'[A-Za-z0-9_-]{43}'], methods:['GET'])]
    public function open(string $token, Request $r): Response
    {
        if (!$this->secure($r)) throw $this->createAccessDeniedException('HTTPS obligatoire.');
        $hash = hash('sha256', $token);
        $i = $this->em->getRepository(CredentialRequest::class)->findOneBy(['tokenHash'=>$hash]);
        if (!$i || !$i->usable()) throw $this->createNotFoundException('Invitation expirée, révoquée ou terminée.');
        $r->getSession()->set('ds_credential_request', $hash);
        return $this->redirectToRoute('ds_credential_request_landing');
    }
    #[Route('/invitation', name:'ds_credential_request_landing', methods:['GET'])]
    public function landing(Request $r): Response
    {
        if (!$this->secure($r)) throw $this->createAccessDeniedException('HTTPS obligatoire.');
        $i = $this->context->current($r);
        if (!$i) throw $this->createNotFoundException('Invitation indisponible.');
        $user = $this->getUser();
        $correct = $user instanceof User && $user->getEmail() === $i->clientEmail && !$this->isGranted('ROLE_ADMIN');
        return $this->render('invitation/index.html.twig', ['invitation'=>$this->info($i),'correct'=>$correct,'connected'=>$user instanceof User,
            'exists'=>(bool)$this->em->getRepository(User::class)->findOneBy(['email'=>$i->clientEmail])]);
    }
    #[Route('/api/credential-requests', name:'ds_credential_requests', methods:['GET'])]
    public function listing(Request $r): JsonResponse
    {
        $user = $this->me();
        $incoming = $this->context->current($r);
        $rows = $this->em->getRepository(CredentialRequest::class)->findBy(['sender'=>$user], ['createdAt'=>'DESC'], 100);
        return $this->json(['outgoing'=>array_map(fn(CredentialRequest $i)=>$this->info($i),$rows),
            'incoming'=>$incoming && $incoming->clientEmail === $user->getEmail() ? $this->info($incoming) : null]);
    }
    #[Route('/api/credential-requests', name:'ds_credential_requests_create', methods:['POST'])]
    public function create(Request $r, MailerInterface $mailer, #[Autowire(service:'limiter.ds_credential_request')] RateLimiterFactory $limiter): JsonResponse
    {
        $user = $this->me();
        if ($user->isInvitedClient()) return $this->json(['error'=>'Les clients invités ne peuvent pas créer de nouvelles invitations.'],403);
        if (!$this->secure($r) || !$this->csrf($r)) return $this->json(['error'=>'HTTPS et CSRF valides obligatoires.'],403);
        if (!$limiter->create($user->getId())->consume(1)->isAccepted()) return $this->json(['error'=>'Trop de demandes. Réessayez plus tard.'],429);
        if (strlen($r->getContent()) > 8192) return $this->json(['error'=>'Demande trop volumineuse.'],413);
        $b = json_decode($r->getContent(),true);
        if (!is_array($b)) return $this->json(['error'=>'JSON invalide.'],400);
        $client = strtolower(trim(is_string($b['clientEmail']??null)?$b['clientEmail']:''));
        $recipient = strtolower(trim(is_string($b['recipientEmail']??null)?$b['recipientEmail']:''));
        $title = trim(is_string($b['title']??null)?$b['title']:'');
        $days = $b['days']??7;
        if (!filter_var($client,FILTER_VALIDATE_EMAIL)||strlen($client)>180||!filter_var($recipient,FILTER_VALIDATE_EMAIL)||strlen($recipient)>180||$client===$recipient||$title===''||strlen($title)>200||!in_array($days,[1,7,30],true)) return $this->json(['error'=>'Vérifiez les adresses, le titre et la durée. Le destinataire doit être différent du client.'],422);
        $to = $this->em->getRepository(User::class)->findOneBy(['email'=>$recipient]);
        if (!$to || $to->isDisabled() || in_array('ROLE_ADMIN',$to->getRoles(),true) || !$to->getSharingPublicKey()) return $this->json(['error'=>'Le destinataire doit disposer d’un coffre actif et initialisé.'],422);
        $clientAccount=$this->em->getRepository(User::class)->findOneBy(['email'=>$client]);
        if ($clientAccount && ($clientAccount->isDisabled() || in_array('ROLE_ADMIN',$clientAccount->getRoles(),true))) return $this->json(['error'=>'Ce compte ne peut pas répondre à une invitation.'],422);
        $token = $this->token();
        try { $url = $this->link($token); } catch (\RuntimeException $e) { return $this->json(['error'=>$e->getMessage()],503); }
        $i = new CredentialRequest();
        $i->id = Uuid::v4()->toRfc4122(); $i->sender=$user; $i->recipient=$to; $i->clientEmail=$client; $i->title=$title;
        $i->tokenHash=hash('sha256',$token); $i->createdAt=$this->now(); $i->expiresAt=$i->createdAt->modify('+'.$days.' days');
        $this->em->persist($i); $this->em->flush();
        $delivery = $this->deliver($i,$url,$mailer);
        return $this->json(['request'=>$this->info($i),'url'=>$url,'delivery'=>$delivery],201);
    }
    private function deliver(CredentialRequest $i,string $url,MailerInterface $mailer): string
    {
        if (!str_starts_with($this->mailerDsn,'brevo+api://') || !filter_var($this->from,FILTER_VALIDATE_EMAIL) || str_ends_with($this->from,'.invalid')) return 'manual';
        try {
            $sender=$i->sender->getEmail(); $recipient=$i->recipient->getEmail(); $expiry=$i->expiresAt->format('d/m/Y H:i').' UTC';
            $mailer->send((new Email())->from($this->from)->to($i->clientEmail)->subject('Datensis Safe — Invitation à un partage sécurisé')
                ->text("Une demande de partage a été créée par {$sender}.\nDestinataire des identifiants : {$recipient}.\nSi vous attendez cette demande, ouvrez ce lien : {$url}\nExpiration : {$expiry}.\nCréez un compte ou connectez-vous, puis choisissez les identifiants à partager. Vérifiez le destinataire avant de confirmer. Ne transmettez jamais votre mot de passe principal ni un code de vérification. Si cette demande est inattendue, ignorez-la."));
            // Mark only the token that was sent; a simultaneous regeneration must not be marked as delivered.
            $at=$this->now();
            $changed=$this->em->getConnection()->executeStatement('UPDATE vault_credential_request SET sent_at=:at WHERE id=:id AND token_hash=:hash', ['at'=>$at->format('Y-m-d H:i:s'),'id'=>$i->id,'hash'=>$i->tokenHash]);
            if ($changed===1) $i->sentAt=$at;
            return 'sent';
        } catch (\Throwable) { return 'failed'; }
    }
    #[Route('/api/credential-requests/{id}/renew', name:'ds_credential_requests_renew', requirements:['id'=>'[a-fA-F0-9-]{36}'], methods:['POST'])]
    public function renew(string $id, Request $r, MailerInterface $mailer, #[Autowire(service:'limiter.ds_credential_request')] RateLimiterFactory $limiter): JsonResponse
    {
        $user=$this->me();
        if ($user->isInvitedClient() || !$this->secure($r) || !$this->csrf($r)) return $this->json(['error'=>'Accès refusé.'],403);
        if (!$limiter->create($user->getId())->consume(1)->isAccepted()) return $this->json(['error'=>'Trop de demandes. Réessayez plus tard.'],429);
        $i=$this->em->getRepository(CredentialRequest::class)->findOneBy(['id'=>$id,'sender'=>$user]);
        if (!$i || !$i->usable() || !$i->recipient->getSharingPublicKey()) return $this->json(['error'=>'Invitation indisponible. Créez une nouvelle demande si nécessaire.'],409);
        $token=$this->token();
        try { $url=$this->link($token); } catch (\RuntimeException $e) { return $this->json(['error'=>$e->getMessage()],503); }
        $hash=hash('sha256',$token);
        $changed=$this->em->getConnection()->executeStatement('UPDATE vault_credential_request SET token_hash=:new,sent_at=NULL WHERE id=:id AND sender_id=:sender AND token_hash=:old AND completed_at IS NULL AND revoked_at IS NULL AND expires_at>:now', ['new'=>$hash,'id'=>$id,'sender'=>$user->getId(),'old'=>$i->tokenHash,'now'=>$this->now()->format('Y-m-d H:i:s')]);
        if ($changed!==1) return $this->json(['error'=>'Invitation modifiée entre-temps. Actualisez.'],409);
        $this->em->refresh($i);
        $delivery=$this->deliver($i,$url,$mailer);
        return $this->json(['request'=>$this->info($i),'url'=>$url,'delivery'=>$delivery]);
    }
    #[Route('/api/credential-requests/{id}/revoke', name:'ds_credential_requests_revoke', requirements:['id'=>'[a-fA-F0-9-]{36}'], methods:['POST'])]
    public function revoke(string $id, Request $r): JsonResponse
    {
        $user=$this->me();
        if (!$this->csrf($r)) return $this->json(['error'=>'CSRF invalide.'],403);
        $changed=$this->em->getConnection()->executeStatement('UPDATE vault_credential_request SET revoked_at=:at WHERE id=:id AND sender_id=:sender AND completed_at IS NULL AND revoked_at IS NULL', ['at'=>$this->now()->format('Y-m-d H:i:s'),'id'=>$id,'sender'=>$user->getId()]);
        return $changed===1?$this->json(['ok'=>true]):$this->json(['error'=>'Demande non modifiable.'],404);
    }
}
