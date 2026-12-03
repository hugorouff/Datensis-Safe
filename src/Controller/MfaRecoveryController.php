<?php
declare(strict_types=1);
namespace App\Controller;
use App\Entity\User;
use App\Security\MfaRecoveryCodes;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;

final class MfaRecoveryController extends AbstractController
{
    public function __construct(#[Autowire('%app.vault_2fa_enabled%')] private readonly bool $enabled, private readonly \App\Security\PasskeyService $passkeys) {}

    #[Route('/account/recovery-codes', name:'app_recovery_codes', methods:['GET','POST'])]
    public function manage(Request $request, MfaRecoveryCodes $codes, UserPasswordHasherInterface $hasher,
        #[Autowire(service:'limiter.vault_recovery_generate')] RateLimiterFactory $limiter): Response
    {
        $user = $this->getUser();
        if (!$this->enabled || !$user instanceof User || $user->isDisabled() || $user->needsPasswordChange()) throw $this->createAccessDeniedException();
        $session = $request->getSession();
        $verified = $session->get('vault_email_verified_at');
        $fresh = is_int($verified) && $verified <= time() && time()-$verified <= 300 && $session->get('vault_2fa_ok') === $user->getId() && $session->get('vault_2fa_policy') === 'brevo-email-v2';
        $new = []; $error = null;
        if ($request->isMethod('POST')) {
            if (!$this->isCsrfTokenValid('recovery_generate',(string)$request->request->get('_token'))) throw $this->createAccessDeniedException();
            if (!$fresh) $error = 'Confirmez votre identite par e-mail avant la generation.';
            elseif (!$limiter->create($user->getId())->consume(1)->isAccepted()) $error = 'Trop de tentatives. Reessayez plus tard.';
            elseif (strlen((string)$request->request->get('password','')) > 1024 || !$hasher->isPasswordValid($user,(string)$request->request->get('password',''))) $error = 'Mot de passe incorrect.';
            else {
                try { $new = $codes->regenerate($user); $session->remove('vault_email_verified_at'); $fresh = false; }
                catch (\Throwable) { $error = 'Generation indisponible.'; }
            }
        }
        $response = $this->render('security/recovery_codes.html.twig',['codes'=>$new,'error'=>$error,'fresh'=>$fresh,'remaining'=>$codes->count($user), 'passkeys'=>$this->passkeys->available()]);
        $response->headers->set('Cache-Control','no-store, private');
        return $response;
    }

    #[Route('/2fa/recovery/verify', name:'app_twofactor_recovery_verify', methods:['POST'])]
    public function verify(Request $request, MfaRecoveryCodes $codes, MailerInterface $mailer,
        #[Autowire('%env(default:app.default_mailer_from:MAILER_FROM)%')] string $from,
        #[Autowire(service:'limiter.vault_email_otp_verify')] RateLimiterFactory $limiter): Response
    {
        $user = $this->getUser();
        if (!$this->enabled || !$user instanceof User || $user->isDisabled() || $user->needsPasswordChange() || !$this->isCsrfTokenValid('2fa',(string)$request->request->get('_token'))) throw $this->createAccessDeniedException();
        if (!$limiter->create($user->getId())->consume(1)->isAccepted()) return new Response('Trop de tentatives.',429,['Cache-Control'=>'no-store']);
        try { $ok = $codes->consume($user,(string)$request->request->get('code','')); }
        catch (\Throwable) { return new Response('Verification indisponible.',503,['Cache-Control'=>'no-store']); }
        if (!$ok) { $this->addFlash('error','Code de secours invalide ou deja utilise.'); return $this->redirectToRoute('app_twofactor_challenge',[],303); }
        $session = $request->getSession();
        $session->migrate(true);
        $session->remove('otp_mail_pending');
        $session->remove('vault_email_verified_at');
        $session->set('vault_2fa_ok',$user->getId());
        $session->set('vault_2fa_policy','recovery-code-v1');
        try { $mailer->send((new Email())->from($from)->to($user->getEmail())->subject('Datensis Safe - Code de secours utilise')->text('Un code de secours MFA a ete utilise. Si vous ne reconnaissez pas cette action, contactez votre administrateur.')); }
        catch (\Throwable) { error_log('[safe-security] recovery_notification_failed'); }
        return $this->redirectToRoute('app_home',[],303);
    }
}
