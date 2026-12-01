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
use Symfony\Component\Mime\Address;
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
        return ['id'=>$i->id,'title'=>$i->title,'message'=>$i->invitationMessage(),'subscriptionNotice'=>CredentialRequest::SUBSCRIPTION_NOTICE,'clientEmail'=>$i->clientEmail,'senderEmail'=>$i->sender->getEmail(), 'recipientEmail'=>$i->recipient->getEmail(),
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
        if (strlen($r->getContent()) > 32768) return $this->json(['error'=>'Demande trop volumineuse.'],413);
        $b = json_decode($r->getContent(),true);
        if (!is_array($b)) return $this->json(['error'=>'JSON invalide.'],400);
        $client = strtolower(trim(is_string($b['clientEmail']??null)?$b['clientEmail']:''));
        $recipient = strtolower(trim(is_string($b['recipientEmail']??null)?$b['recipientEmail']:''));
        $title = trim(is_string($b['title']??null)?$b['title']:'');
        $days = $b['days']??7;
        $message = $b['message'] ?? CredentialRequest::DEFAULT_MESSAGE;
        if (!is_string($message) || !preg_match('//u', $message) || strlen($message)>6000 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $message)) return $this->json(['error'=>'Message invalide ou trop long.'],422);
        $message = trim($message);
        if ($message === '' || preg_match_all('/./us', $message) > 1500) return $this->json(['error'=>'Le message doit contenir entre 1 et 1500 caractères.'],422);
        if (!filter_var($client,FILTER_VALIDATE_EMAIL)||strlen($client)>180||!filter_var($recipient,FILTER_VALIDATE_EMAIL)||strlen($recipient)>180||$client===$recipient||$title===''||strlen($title)>200||!in_array($days,[1,7,14,30],true)) return $this->json(['error'=>'Vérifiez les adresses, le titre et la durée. Le destinataire doit être différent du client.'],422);
        $to = $this->em->getRepository(User::class)->findOneBy(['email'=>$recipient]);
        if (!$to || $to->isDisabled() || in_array('ROLE_ADMIN',$to->getRoles(),true) || !$to->getSharingPublicKey()) return $this->json(['error'=>'Le destinataire doit disposer d’un coffre actif et initialisé.'],422);
        $clientAccount=$this->em->getRepository(User::class)->findOneBy(['email'=>$client]);
        if ($clientAccount && ($clientAccount->isDisabled() || in_array('ROLE_ADMIN',$clientAccount->getRoles(),true))) return $this->json(['error'=>'Ce compte ne peut pas répondre à une invitation.'],422);
        $token = $this->token();
        try { $url = $this->link($token); } catch (\RuntimeException $e) { return $this->json(['error'=>$e->getMessage()],503); }
        $i = new CredentialRequest();
        $i->id = Uuid::v4()->toRfc4122(); $i->sender=$user; $i->recipient=$to; $i->clientEmail=$client; $i->title=$title; $i->message=$message;
        $i->tokenHash=hash('sha256',$token); $i->createdAt=$this->now(); $i->expiresAt=$i->createdAt->modify('+'.$days.' days');
        $this->em->persist($i); $this->em->flush();
        $delivery = $this->deliver($i,$url,$mailer);
        return $this->json(['request'=>$this->info($i),'url'=>$url,'delivery'=>$delivery],201);
    }
    private function deliver(CredentialRequest $i,string $url,MailerInterface $mailer): string
    {
        if (!str_starts_with($this->mailerDsn,'brevo+api://') || !filter_var($this->from,FILTER_VALIDATE_EMAIL) || str_ends_with($this->from,'.invalid')) return 'manual';
        // Local development links may be copied manually, never sent by mail.
        if (parse_url($url, PHP_URL_SCHEME) !== 'https' || in_array(strtolower((string) parse_url($url, PHP_URL_HOST)), ['localhost', '127.0.0.1', '[::1]'], true)) return 'failed';
        try {
            $sender=$i->sender->getEmail(); $recipient=$i->recipient->getEmail(); $expiry=$i->expiresAt->format('d/m/Y H:i').' UTC';
            $message = $i->invitationMessage();
            $subscription = CredentialRequest::SUBSCRIPTION_NOTICE;
            $email = (new Email())->from(new Address($this->from, 'Datensis Safe'))->to($i->clientEmail)->subject('Datensis Safe — Invitation à un partage sécurisé')
                ->text("Demande envoyée par : {$sender}\nDestinataire des accès : {$recipient}\nObjet : {$i->title}\n\nMessage du demandeur :\n{$message}\n\nVous pouvez choisir les accès professionnels que vous êtes autorisé à partager avec ce destinataire, afin de lui permettre de les utiliser. Préférez un accès délégué lorsque le service le permet.\n1. Vérifiez la demande et ouvrez le lien officiel : {$url}\n2. Créez votre compte ou connectez-vous.\n3. Choisissez un accès à partager et vérifiez le destinataire.\n4. Confirmez le partage uniquement si vous êtes d’accord.\n\n{$subscription}\n\nExpiration : {$expiry}. Ne transmettez jamais de secret par e-mail, votre mot de passe principal Safe ni vos codes de vérification. Si la demande est inattendue, ignorez-la.");
            $escape = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            $safeSender = $escape($sender);
            $safeRecipient = $escape($recipient);
            $safeExpiry = $escape($expiry);
            $safeUrl = $escape($url);
            $safeTitle = $escape($i->title);
            $safeMessage = nl2br($escape($message), false);
            $safeSubscription = $escape($subscription);
            $email->html(<<<HTML
<!doctype html><html lang="fr"><body style="margin:0;background:#f0f5f4;font-family:Arial,sans-serif;color:#173c42">
<table role="presentation" width="100%" cellspacing="0" cellpadding="20"><tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#ffffff;border-radius:16px;overflow:hidden">
<tr><td style="background:#00778b;color:#ffffff;padding:26px;font-size:24px;font-weight:bold">Datensis <span style="color:#bce8d4">Safe</span></td></tr>
<tr><td style="padding:32px"><p style="font-size:12px;font-weight:bold;color:#00778b">PARTAGE SÉCURISÉ</p><h1 style="font-size:24px">Vous avez reçu une invitation</h1>
<p>Cette invitation vous permet de partager, avec votre accord, les accès professionnels nécessaires à votre collaboration avec le destinataire indiqué ci-dessous. Préférez un accès délégué lorsque le service le permet.</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="14" style="background:#e8f4ef;border-radius:12px"><tr><td style="font-size:14px;overflow-wrap:anywhere"><strong>Demande envoyée par</strong><br>{$safeSender}<br><br><strong>Destinataire des identifiants</strong><br>{$safeRecipient}<br><br><strong>Objet</strong><br>{$safeTitle}</td></tr></table>
<h2 style="font-size:17px">Message du demandeur</h2><p style="background:#f4f7f6;padding:16px;border-radius:8px;overflow-wrap:anywhere">{$safeMessage}</p>
<h2 style="font-size:17px">Comment répondre ?</h2><ol style="padding-left:22px;line-height:1.6"><li>Vérifiez la demande et ouvrez le lien officiel.</li><li>Créez votre compte ou connectez-vous.</li><li>Choisissez un identifiant professionnel que vous êtes autorisé à partager.</li><li>Vérifiez le destinataire et confirmez uniquement si vous êtes d’accord.</li></ol>
<p style="background:#f0f5f4;padding:14px;border-radius:8px;font-size:14px"><strong>Abonnement mensuel</strong><br>{$safeSubscription}</p>
<p style="text-align:center;margin:28px 0"><a href="{$safeUrl}" style="display:inline-block;background:#00778b;color:#ffffff;padding:15px 24px;border-radius:8px;text-decoration:none;font-weight:bold">Ouvrir mon invitation</a></p>
<p style="font-size:14px">Expiration : <strong>{$safeExpiry}</strong>.</p>
<p style="font-size:12px;color:#52686c;overflow-wrap:anywhere;word-break:break-all">Si le bouton ne fonctionne pas, copiez ce lien dans votre navigateur :<br><a href="{$safeUrl}" style="color:#00778b">{$safeUrl}</a></p>
<p style="font-size:14px;color:#52686c">Vérifiez le destinataire avant de confirmer. Ne communiquez jamais votre mot de passe principal ni un code de vérification. Si cette invitation est inattendue, ignorez-la.</p></td></tr>
<tr><td style="border-top:1px solid #dce8e5;padding:20px 32px;font-size:12px;color:#52686c">Datensis Safe · Message automatique de sécurité</td></tr></table></td></tr></table></body></html>
HTML);
            $mailer->send($email);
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
