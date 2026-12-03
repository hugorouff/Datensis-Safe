<?php

declare(strict_types=1);
namespace App\EventSubscriber;

use App\Entity\User;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/** A vault salt changes only at initialization/rotation. Bind web sessions and ciphertext writes to it. */
final class VaultEpochSubscriber
{
    public const SESSION_KEY = 'safe_vault_epoch_v1';
    private const WRITES = ['app_vault_entry_create','app_vault_entry_update','send_create','ds_shares_register_keys','ds_shares_create','ds_shares_update_content','ds_admin_invite_create'];
    public function __construct(private readonly Security $security, private readonly TokenStorageInterface $tokens) {}

    #[AsEventListener(event: LoginSuccessEvent::class)]
    public function login(LoginSuccessEvent $event): void
    {
        $user = $event->getUser(); $request = $event->getRequest();
        if ($user instanceof User && $request->hasSession()) $request->getSession()->set(self::SESSION_KEY, ['id'=>$user->getId(),'salt'=>$user->getVaultSalt()]);
    }

    #[AsEventListener(event: KernelEvents::REQUEST, priority: -11)]
    public function protect(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) return;
        $request = $event->getRequest(); $path = $request->getPathInfo();
        if (preg_match('#^/(?:api/extension/|assets/|icons/|_profiler/|_wdt/|contribute/|invitation(?:/|$)|s/|api/send-public/)#', $path)) return;
        $user = $this->security->getUser();
        if (!$user instanceof User || !$request->hasSession()) return;
        $salt = $user->getVaultSalt(); $session = $request->getSession();
        if ($session->get(self::SESSION_KEY) !== ['id'=>$user->getId(),'salt'=>$salt]) {
            $this->tokens->setToken(null); $session->invalidate();
            if ($path==='/auth/session') {
                $event->setResponse(new JsonResponse(['authenticated'=>false],200,['Cache-Control'=>'no-store']));
                return;
            }
            $event->setResponse(str_starts_with($path,'/api/')
                ? new JsonResponse(['error'=>'Session invalidee. Reconnectez-vous.'],401,['Cache-Control'=>'no-store'])
                : new RedirectResponse('/login',302,['Cache-Control'=>'no-store']));
            return;
        }
        if (in_array($request->attributes->get('_route'),self::WRITES,true) && ($salt === null || $request->headers->get('X-Safe-Vault-Salt') !== $salt)) {
            $event->setResponse(new JsonResponse(['error'=>'Version du coffre invalide. Rechargez et deverrouillez le coffre.'],409,['Cache-Control'=>'no-store']));
        }
    }
}
