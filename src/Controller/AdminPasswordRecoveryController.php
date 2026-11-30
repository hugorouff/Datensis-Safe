<?php

declare(strict_types=1);
namespace App\Controller;

use App\Entity\User;
use App\Service\AdminAccountService;
use App\Service\PasswordResetToken;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\{Request, Response};
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;

final class AdminPasswordRecoveryController extends AbstractController
{
    #[Route('/admin/recuperation', name: 'ds_admin_password_recovery', methods: ['GET','POST'])]
    public function recovery(Request $r, EntityManagerInterface $em, PasswordResetToken $tokens, AdminAccountService $audit, UserPasswordHasherInterface $hasher, #[Autowire(service:'limiter.ds_admin_unlock')] RateLimiterFactory $limiter): Response
    {
        $this->denyAccessUnlessGranted('ROLE_ADMIN');
        $actor = $this->getUser();
        if (!$r->isSecure() || !$actor instanceof User || $actor->isDisabled()) throw $this->createAccessDeniedException();
        $db = $em->getConnection();
        $cutoff = time() - 3600;
        $code = null; $recipient = null; $error = null;
        if ($r->isMethod('POST')) {
            if (!$this->isCsrfTokenValid('admin_password_recovery_'.$actor->getId(), $r->request->getString('_csrf_token'))) throw $this->createAccessDeniedException();
            if (!$limiter->create('recovery:'.$actor->getId())->consume(1)->isAccepted()) return new Response('Trop de tentatives.', 429, ['Cache-Control'=>'no-store']);
            if ($r->request->getString('verified') !== '1' || !$hasher->isPasswordValid($actor, $r->request->getString('admin_password'))) {
                $error = 'Confirmez votre mot de passe et la verification de l’identité.';
            } else {
                $id = $r->request->getString('user_id');
                $user = preg_match('/\A[a-f0-9-]{36}\z/D', $id) ? $em->find(User::class, $id) : null;
                if (!$user instanceof User || $user->isDisabled() || in_array('ROLE_ADMIN', $user->getRoles(), true)) {
                    $error = 'Demande non eligible.';
                } else {
                    $code = $db->transactional(function ($db) use ($id, $cutoff, $actor, $user, $tokens, $audit): ?string {
                        if ($db->executeStatement('DELETE FROM vault_password_reset_request WHERE user_id=:id AND requested_at >= :cutoff', ['id'=>$id,'cutoff'=>$cutoff]) !== 1) return null;
                        $audit->audit($actor->getEmail(), $user->getEmail(), 'user.manual_password_reset_authorized');
                        return $tokens->issue($user, time());
                    });
                    if ($code === null) $error = 'Demande expiree ou deja traitee.';
                    else $recipient = $user->getEmail();
                }
            }
        }
        $rows = $db->fetchAllAssociative('SELECT r.user_id, r.requested_at, u.email FROM vault_password_reset_request r JOIN vault_user u ON u.id=r.user_id WHERE r.requested_at >= :cutoff AND u.disabled_at IS NULL AND CAST(u.roles AS TEXT) NOT LIKE :admin ORDER BY r.requested_at DESC LIMIT 100', ['cutoff'=>$cutoff,'admin'=>'%ROLE_ADMIN%']);
        return $this->render('admin/password_recovery.html.twig', ['requests'=>$rows,'code'=>$code,'recipient'=>$recipient,'error'=>$error], new Response('', 200, ['Cache-Control'=>'private, no-store, max-age=0','Referrer-Policy'=>'no-referrer']));
    }
}
