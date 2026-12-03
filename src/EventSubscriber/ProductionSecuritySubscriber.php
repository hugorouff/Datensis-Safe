<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use App\Entity\User;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/** Production policy. No passwords, tokens, URLs, request bodies or raw user IDs in logs. */
final class ProductionSecuritySubscriber
{
    private const ABSOLUTE_SECONDS = 28800;
    private const IDLE_SECONDS = 900;
    private const START = 'safe_security_started_at';
    private const LAST = 'safe_security_last_request_at';

    public function __construct(
        private readonly Security $security,
        private readonly TokenStorageInterface $tokens,
        #[Autowire('%kernel.environment%')] private readonly string $environment,
        #[Autowire('%kernel.secret%')] private readonly string $secret,
    ) {}

    #[AsEventListener(event: KernelEvents::REQUEST, priority: 31)]
    public function enforceTransport(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || $this->environment !== 'prod') return;
        if (!$event->getRequest()->isSecure()) {
            $event->setResponse(new Response('HTTPS obligatoire.', 403, ['Cache-Control' => 'no-store']));
        }
    }

    #[AsEventListener(event: LoginSuccessEvent::class)]
    public function login(LoginSuccessEvent $event): void
    {
        if ($this->environment !== 'prod') return;
        $request = $event->getRequest();
        if ($request->hasSession()) {
            $request->getSession()->set(self::START, time());
            $request->getSession()->set(self::LAST, time());
        }
        $this->audit('password_authenticated', 200, $event->getUser());
    }

    #[AsEventListener(event: LoginFailureEvent::class)]
    public function failed(LoginFailureEvent $event): void
    {
        if ($this->environment === 'prod') $this->audit('password_authentication_failed', 401);
    }

    #[AsEventListener(event: KernelEvents::REQUEST, priority: -10)]
    public function enforceLifetime(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || $this->environment !== 'prod') return;
        $request = $event->getRequest();
        $path = $request->getPathInfo();
        if (str_starts_with($path, '/api/extension/') || str_starts_with($path, '/assets/') || str_starts_with($path, '/icons/')) return;
        $user = $this->security->getUser();
        if (!$user instanceof User || !$request->hasSession()) return;
        $session = $request->getSession();
        $start = $session->get(self::START);
        $last = $session->get(self::LAST);
        $now = time();
        if (!is_int($start) || !is_int($last) || $start > $now || $last > $now || $now - $start >= self::ABSOLUTE_SECONDS || $now - $last >= self::IDLE_SECONDS) {
            $this->audit('web_session_expired', 401, $user);
            $this->tokens->setToken(null);
            $session->invalidate();
            $event->setResponse(str_starts_with($path, '/api/') || $path === '/auth/session'
                ? new JsonResponse(['error' => 'Session expiree. Reconnectez-vous.'], 401, ['Cache-Control' => 'no-store'])
                : new RedirectResponse('/login', 302, ['Cache-Control' => 'no-store']));
            return;
        }
        $session->set(self::LAST, $now);
    }

    #[AsEventListener(event: KernelEvents::RESPONSE, priority: -30)]
    public function response(ResponseEvent $event): void
    {
        if (!$event->isMainRequest() || $this->environment !== 'prod') return;
        $request = $event->getRequest();
        if (in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS'], true)) return;
        $route = $request->attributes->get('_route');
        if (!is_string($route) || !preg_match('/\A[a-zA-Z0-9_]{1,100}\z/D', $route)) return;
        if (!preg_match('/\A(?:ds_admin_|ds_shares_|ds_credential_requests_|app_twofactor_|app_ext_(?:session|logout|send_|initialize)|app_vault_(?:initialize|rekey)|send_(?:create|update|delete)|app_logout|ds_account_activate|.*(?:password_reset|password_forgot))/D', $route)) return;
        // A 200 on app_ext_session can be an OTP challenge, not a completed login.
        $this->audit('response_'.$route, $event->getResponse()->getStatusCode(), $this->security->getUser());
    }

    private function audit(string $event, int $status, mixed $user = null): void
    {
        $record = ['event' => $event, 'status' => $status, 'time' => gmdate('c')];
        if ($user instanceof User) $record['actor'] = hash_hmac('sha256', (string) $user->getId(), $this->secret);
        error_log('[safe-security] '.json_encode($record, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }
}
