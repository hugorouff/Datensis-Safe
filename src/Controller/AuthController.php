<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\User;
use App\Service\CredentialRequestContext;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;
use Symfony\Component\Uid\Uuid;

final class AuthController extends AbstractController
{
    // Permet de changer de compte depuis un onglet de connexion conserve par Edge,
    // sans utiliser une fenetre privee. Ne fournit aucun secret.
    #[Route('/auth/session', name: 'app_auth_session', methods: ['GET'])]
    public function sessionState(CsrfTokenManagerInterface $csrf): JsonResponse
    {
        $user = $this->getUser();
        return new JsonResponse([
            'authenticated' => $user instanceof User,
            'logoutCsrf' => $user instanceof User ? $csrf->getToken('logout')->getValue() : null,
        ], 200, ['Cache-Control' => 'no-store, private']);
    }

    #[Route('/login', name: 'app_login', methods: ['GET', 'POST'])]
    public function login(
        Request $request,
        AuthenticationUtils $authenticationUtils,
        bool $allowRegistration,
        CredentialRequestContext $invitationContext,
        #[\Symfony\Component\DependencyInjection\Attribute\Autowire('%app.vault_2fa_enabled%')] bool $twoFactorEnabled,
    ): Response
    {
        if ($this->getUser() !== null) {
            // An already authenticated session is NOT equivalent to verified 2FA.
            return $this->redirectToRoute($twoFactorEnabled ? 'app_twofactor_challenge' : ($this->isGranted('ROLE_ADMIN') ? 'app_admin' : 'app_vault'));
        }

        $registeredEmail = $request->getSession()->getFlashBag()->get('registered_email')[0] ?? null;

        return $this->render('auth/login.html.twig', [
            'last_username' => $registeredEmail ?? $invitationContext->current($request)?->clientEmail ?? $authenticationUtils->getLastUsername(),
            'error' => $authenticationUtils->getLastAuthenticationError(),
            'allow_registration' => $allowRegistration || $invitationContext->current($request) !== null,
            'vault_2fa_enabled' => $twoFactorEnabled,
        ]);
    }

    #[Route('/register', name: 'app_register', methods: ['GET', 'POST'])]
    public function register(
        Request $request,
        EntityManagerInterface $em,
        UserPasswordHasherInterface $passwordHasher,
        \App\Security\CompromisedPassword $compromisedPassword,
        bool $allowRegistration,
        CredentialRequestContext $invitationContext,
        #[\Symfony\Component\DependencyInjection\Attribute\Autowire('%app.vault_2fa_enabled%')] bool $twoFactorEnabled,
    ): Response {
        $invitation = $invitationContext->current($request);
        if (!$allowRegistration && !$invitation) {
            throw $this->createNotFoundException('Inscriptions desactivees.');
        }
        if ($this->getUser() !== null) {
            // An already authenticated session is NOT equivalent to verified 2FA.
            return $this->redirectToRoute($twoFactorEnabled ? 'app_twofactor_challenge' : ($this->isGranted('ROLE_ADMIN') ? 'app_admin' : 'app_vault'));
        }

        $email = $invitation?->clientEmail ?? '';
        if ($request->isMethod('POST')) {
            if (!$this->isCsrfTokenValid('register', (string) $request->request->get('_csrf_token', ''))) {
                throw $this->createAccessDeniedException('CSRF invalide.');
            }
            $email = strtolower(trim((string) $request->request->get('email', '')));
            $password = (string) $request->request->get('password', '');
            $confirm = (string) $request->request->get('confirm', '');
            if ($invitation && $email !== $invitation->clientEmail) {
                $this->addFlash('error', 'Utilisez l’adresse destinataire de l’invitation.');
            } elseif (strlen($email) > 180 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
                $this->addFlash('error', 'Adresse e-mail invalide.');
            } elseif (strlen($password) < 12 || strlen($password) > 1024) {
                $this->addFlash('error', 'Choisissez un mot de passe de connexion entre 12 et 1024 caracteres.');
            } elseif (!hash_equals($password, $confirm)) {
                $this->addFlash('error', 'Les deux mots de passe ne correspondent pas.');
            } elseif (($reason = $compromisedPassword->rejection($password)) !== null) {
                $this->addFlash('error', $reason);
            } elseif ($em->getRepository(User::class)->findOneBy(['email' => $email])) {
                $this->addFlash('error', 'Adresse deja utilisee.');
            } else {
                $user = new User(Uuid::v4()->toRfc4122(), $email);
                if ($invitation) $user->markInvitedClient();
                $user->setPasswordHash($passwordHasher->hashPassword($user, $password));
                $em->persist($user);
                try {
                    $em->flush();
                    $this->addFlash('registered_email', $email);
                    $this->addFlash('success', $twoFactorEnabled
                        ? 'Compte créé. Connectez-vous pour recevoir votre code de vérification par e-mail.'
                        : 'Compte créé. Connectez-vous pour initialiser votre coffre.');
                    return $this->redirectToRoute('app_login', [], Response::HTTP_SEE_OTHER);
                } catch (UniqueConstraintViolationException) {
                    $this->addFlash('error', 'Cette adresse e-mail est déjà utilisée.');
                }
            }
        }

        return $this->render('auth/register.html.twig', [
            'email' => $invitation?->clientEmail ?? $email,
            'invited' => $invitation !== null,
            'vault_2fa_enabled' => $twoFactorEnabled,
        ]);
    }

    #[Route('/logout', name: 'app_logout', methods: ['POST'])]
    public function logout(): never
    {
        throw new \LogicException('Intercepte par le pare-feu de Symfony.');
    }
}
