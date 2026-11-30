<?php

declare(strict_types=1);
namespace App\EventSubscriber;
use App\Security\LoginLockout;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Http\Authenticator\FormLoginAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

final class LoginLockoutSubscriber
{
    public function __construct(private readonly LoginLockout $lockout) {}
    #[AsEventListener(event: CheckPassportEvent::class, priority: 384)]
    public function check(CheckPassportEvent $event): void
    {
        if (!$event->getAuthenticator() instanceof FormLoginAuthenticator) return;
        $email = $event->getPassport()->getBadge(UserBadge::class)->getUserIdentifier();
        if ($this->lockout->remaining($email) > 0) throw new CustomUserMessageAuthenticationException('Trop de tentatives. Connexion temporairement bloquee pendant une heure.');
    }
    #[AsEventListener(event: CheckPassportEvent::class, priority: -64)]
    public function recheck(CheckPassportEvent $event): void
    {
        // A parallel failing request may have blocked the account during password verification.
        $this->check($event);
    }
    #[AsEventListener(event: LoginFailureEvent::class)]
    public function fail(LoginFailureEvent $event): void
    {
        if (!$event->getAuthenticator() instanceof FormLoginAuthenticator) return;
        $exception = $event->getException();
        if (!$exception instanceof BadCredentialsException && !$exception instanceof UserNotFoundException) return;
        $email = $event->getPassport()?->getBadge(UserBadge::class)?->getUserIdentifier();
        if (is_string($email) && $email !== '' && $this->lockout->failure($email) > 0) {
            $event->getRequest()->getSession()->set(\Symfony\Component\Security\Http\SecurityRequestAttributes::AUTHENTICATION_ERROR, new CustomUserMessageAuthenticationException('Cinq tentatives incorrectes. Connexion bloquee pendant une heure.'));
        }
    }
    #[AsEventListener(event: LoginSuccessEvent::class)]
    public function success(LoginSuccessEvent $event): void
    {
        if ($event->getAuthenticator() instanceof FormLoginAuthenticator) $this->lockout->success($event->getUser()->getUserIdentifier());
    }
}
