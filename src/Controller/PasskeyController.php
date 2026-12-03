<?php
declare(strict_types=1);
namespace App\Controller;
use App\Entity\User;
use App\Security\PasskeyService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;

final class PasskeyController extends AbstractController
{
    public function __construct(private readonly PasskeyService $passkeys, #[Autowire('%app.vault_2fa_enabled%')] private readonly bool $mfa) {}
    private function account(Request $request, bool $fresh): User
    {
        $user = $this->getUser();
        if (!$this->mfa || !$this->passkeys->available() || !$request->isSecure() || !$this->passkeys->matchesOrigin($request->getSchemeAndHttpHost()) || !$user instanceof User || $user->isDisabled() || $user->needsPasswordChange()) throw $this->createAccessDeniedException();
        if ($fresh && !$this->fresh($request,$user)) throw $this->createAccessDeniedException('Confirmation e-mail requise.');
        return $user;
    }
    private function fresh(Request $request, User $user): bool
    {
        $s=$request->getSession(); $date=$s->get('vault_email_verified_at');
        return is_int($date) && $date<=time() && time()-$date<=300 && $s->get('vault_2fa_ok')===$user->getId() && $s->get('vault_2fa_policy')==='brevo-email-v2';
    }
    #[Route('/account/passkeys', name:'app_passkeys', methods:['GET'])]
    public function manage(Request $request): Response
    {
        $user=$this->account($request,false);
        $response=$this->render('security/passkeys.html.twig',['keys'=>$this->passkeys->listing($user),'fresh'=>$this->fresh($request,$user)]);
        $response->headers->set('Cache-Control','no-store, private');
        return $response;
    }
    #[Route('/account/passkeys/options', name:'app_passkey_create_options', methods:['POST'])]
    #[Route('/account/passkeys/register', name:'app_passkey_register', methods:['POST'])]
    #[Route('/2fa/passkey/options', name:'app_twofactor_passkey_options', methods:['POST'])]
    #[Route('/2fa/passkey/verify', name:'app_twofactor_passkey_verify', methods:['POST'])]
    public function ceremony(Request $request, #[Autowire(service:'limiter.vault_passkey')] RateLimiterFactory $limiter): Response
    {
        $registration=str_starts_with($request->getPathInfo(),'/account/');
        $user=$this->account($request,$registration);
        if (!$this->isCsrfTokenValid('passkey',(string)$request->headers->get('X-CSRF-Token',''))) throw $this->createAccessDeniedException();
        $headers=['Cache-Control'=>'no-store'];
        if (!$limiter->create($user->getId())->consume(1)->isAccepted()) return $this->json(['error'=>'Trop de tentatives.'],429,$headers);
        try {
            if (str_ends_with($request->getPathInfo(),'/options')) return $this->json(['publicKey'=>$this->passkeys->options($user,$request->getSession(),$registration)],200,$headers);
            $this->passkeys->finish($user,$request->getSession(),$request->getContent(),$registration);
            $session=$request->getSession();
            $session->remove('vault_email_verified_at');
            if (!$registration) {
                $session->migrate(true);
                $session->remove('otp_mail_pending');
                $session->set('vault_2fa_ok',$user->getId());
                $session->set('vault_2fa_policy','passkey-v1');
            }
            return $this->json(['ok'=>true,'redirect'=>$this->generateUrl($registration?'app_passkeys':'app_home')],200,$headers);
        } catch (\Throwable) { return $this->json(['error'=>'Verification WebAuthn impossible.'],400,$headers); }
    }
    #[Route('/account/passkeys/{id}/revoke', name:'app_passkey_revoke', methods:['POST'], requirements:['id'=>'[a-f0-9]{64}'])]
    public function revoke(Request $request, string $id): Response
    {
        $user=$this->account($request,true);
        if (!$this->isCsrfTokenValid('passkey-revoke-'.$id,(string)$request->request->get('_token'))) throw $this->createAccessDeniedException();
        $this->passkeys->revoke($user,$id);
        $request->getSession()->remove('vault_email_verified_at');
        return $this->redirectToRoute('app_passkeys',[],303);
    }
}
