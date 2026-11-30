<?php

declare(strict_types=1);
namespace App\Controller;

use App\Entity\User;
use App\Service\PasswordResetToken;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\{Request, Response};
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;

final class PasswordResetController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $em,
        private readonly PasswordResetToken $tokens,
        #[Autowire('%env(DEFAULT_URI)%')] private readonly string $baseUri,
        #[Autowire('%env(MAILER_DSN)%')] private readonly string $mailerDsn,
        #[Autowire('%env(default:app.default_mailer_from:MAILER_FROM)%')] private readonly string $from,
    ) {}

    private function base(): ?string
    {
        $base = rtrim($this->baseUri, '/');
        $p = parse_url($base);
        if (!is_array($p) || ($p['scheme'] ?? '') !== 'https' || empty($p['host']) || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment']) || !in_array($p['path'] ?? '', ['', '/'], true)) return null;
        return $base;
    }

    private function eligible(?User $user): bool
    {
        return $user !== null && !$user->isDisabled() && !in_array('ROLE_ADMIN', $user->getRoles(), true);
    }

    #[Route('/mot-de-passe-oublie', name: 'app_password_forgot', methods: ['GET','POST'])]
    public function forgot(Request $r, MailerInterface $mailer, #[Autowire(service:'limiter.ds_reset_ip')] RateLimiterFactory $ip, #[Autowire(service:'limiter.ds_reset_email')] RateLimiterFactory $emailLimiter): Response
    {
        $base = $this->base();
        $ready = $base !== null && $this->mailerDsn !== '' && !str_starts_with($this->mailerDsn, 'null://') && filter_var($this->from, FILTER_VALIDATE_EMAIL) && !str_ends_with($this->from, '.invalid');
        if ($r->isMethod('POST')) {
            if (!$r->isSecure() || !$this->isCsrfTokenValid('password_forgot', $r->request->getString('_csrf_token'))) throw $this->createAccessDeniedException('HTTPS et CSRF requis.');
            $email = strtolower(trim($r->request->getString('email')));
            if (strlen($email) <= 180 && filter_var($email, FILTER_VALIDATE_EMAIL)
                && $ip->create($r->getClientIp() ?? 'unknown')->consume(1)->isAccepted()
                && $emailLimiter->create(hash('sha256', $email))->consume(1)->isAccepted()) {
                $user = $this->em->getRepository(User::class)->findOneBy(['email'=>$email]);
                if ($this->eligible($user) && !$ready) {
                    $this->em->getConnection()->executeStatement('INSERT INTO vault_password_reset_request (user_id, requested_at) VALUES (:id, :now) ON CONFLICT (user_id) DO UPDATE SET requested_at = excluded.requested_at', ['id'=>$user->getId(),'now'=>time()]);
                } elseif ($this->eligible($user)) {
                    $url = $base.'/reinitialiser-mot-de-passe#'.$this->tokens->issue($user, time());
                    try {
                        $mailer->send((new Email())->from($this->from)->to($email)->subject('Datensis Safe - Réinitialisation de connexion')->text("Ouvrez ce lien dans les 15 minutes :\n".$url."\n\nCe lien est confidentiel. Ne le transférez pas. Il change uniquement le mot de passe de connexion. Votre ancienne phrase secrète ou votre clé de récupération déjà activée reste nécessaire pour récupérer un coffre existant. Si vous n'avez rien demandé, ignorez ce message."));
                    } catch (\Exception) { /* Ne pas divulguer le compte ni le lien dans une erreur. */ }
                }
            }
            $this->addFlash('success', $ready ? 'Si un compte éligible existe, un lien vous sera envoyé.' : 'Si un compte éligible existe, votre demande sera disponible pour un administrateur. Contactez-le par un canal sécurisé.');
            return $this->redirectToRoute('app_password_forgot', [], 303);
        }
        return $this->render('auth/password_forgot.html.twig', ['ready'=>$ready]);
    }

    #[Route('/reinitialiser-mot-de-passe', name: 'app_password_reset', methods: ['GET','POST'])]
    public function reset(Request $r, UserPasswordHasherInterface $hasher, #[Autowire(service:'limiter.ds_reset_verify')] RateLimiterFactory $limiter): Response
    {
        if (!$r->isSecure()) throw $this->createAccessDeniedException('HTTPS requis.');
        if ($this->getUser() !== null) return $this->render('auth/password_reset.html.twig', ['message'=>'Déconnectez-vous puis ouvrez de nouveau le lien reçu.', 'connected'=>true]);
        $message = null;
        if ($r->isMethod('POST')) {
            if (!$this->isCsrfTokenValid('password_reset', $r->request->getString('_csrf_token'))) throw $this->createAccessDeniedException('CSRF invalide.');
            if (!$limiter->create($r->getClientIp() ?? 'unknown')->consume(1)->isAccepted()) return new Response('Trop de tentatives.', 429);
            $token = trim($r->request->getString('token'));
            $password = $r->request->getString('password');
            $confirm = $r->request->getString('confirm');
            $id = $this->tokens->userId($token);
            $user = $id ? $this->em->find(User::class, $id) : null;
            if (!$this->eligible($user) || !$this->tokens->valid($token, $user, time())) $message = 'Lien invalide, expiré ou déjà utilisé. Demandez un nouveau lien.';
            elseif (strlen($password)<12 || strlen($password)>1024 || !hash_equals($password,$confirm)) $message = 'Choisissez un mot de passe de 12 caractères minimum et confirmez-le.';
            elseif ($hasher->isPasswordValid($user,$password)) $message = 'Choisissez un mot de passe différent de celui actuellement utilisé.';
            else {
                $old = $user->getPassword();
                $new = $hasher->hashPassword($user,$password);
                $db = $this->em->getConnection();
                $changed = $db->transactional(function ($db) use ($user,$old,$new,$token): int {
                    if (!$this->tokens->valid($token,$user,time())) return 0;
                    // Compare-and-swap : un seul POST concurrent peut utiliser le lien.
                    $n = $db->executeStatement('UPDATE vault_user SET password_hash=:new, must_change_password=FALSE WHERE id=:id AND email=:email AND password_hash=:old AND disabled_at IS NULL AND CAST(roles AS TEXT) NOT LIKE :admin', ['new'=>$new,'id'=>$user->getId(),'email'=>$user->getEmail(),'old'=>$old,'admin'=>'%ROLE_ADMIN%']);
                    if ($n === 1) {
                        $db->executeStatement('DELETE FROM vault_extension_session WHERE owner_id=:id',['id'=>$user->getId()]);
                        $db->executeStatement('DELETE FROM vault_password_reset_request WHERE user_id=:id',['id'=>$user->getId()]);
                    }
                    return $n;
                });
                if ($changed === 1) {
                    $r->getSession()->invalidate();
                    $this->addFlash('success','Mot de passe de connexion réinitialisé. Pour un coffre existant, utilisez votre ancienne phrase secrète ou votre clé de récupération déjà activée.');
                    return $this->redirectToRoute('app_login', [], 303);
                }
                $message = 'Lien invalide ou déjà utilisé.';
            }
        }
        return $this->render('auth/password_reset.html.twig', ['message'=>$message,'connected'=>false]);
    }
}
