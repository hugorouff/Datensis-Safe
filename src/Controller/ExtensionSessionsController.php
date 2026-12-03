<?php

declare(strict_types=1);
namespace App\Controller;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

final class ExtensionSessionsController extends AbstractController
{
    #[Route('/security/extension-sessions', name: 'app_extension_sessions', methods: ['GET','POST'])]
    public function index(Request $request, EntityManagerInterface $em, UserPasswordHasherInterface $hasher,
        #[Target('safe_session_reauth')] RateLimiterFactoryInterface $limiter): Response
    {
        $this->denyAccessUnlessGranted('ROLE_USER');
        $user = $this->getUser();
        if (!$user instanceof User || $user->isDisabled() || $user->needsPasswordChange()) throw $this->createAccessDeniedException();
        $conn = $em->getConnection();
        $owner = $user->getId();
        if ($request->isMethod('POST')) {
            if (!$this->isCsrfTokenValid('safe_extension_sessions', $request->request->getString('_csrf_token'))) throw $this->createAccessDeniedException();
            $action = $request->request->getString('action');
            $id = $request->request->getString('id');
            if ($action !== 'all' && ($action !== 'one' || !preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/iD', $id))) return new Response('Action invalide.', 400);
            $password = $request->request->getString('password');
            $allowed = $limiter->create($owner)->consume(1)->isAccepted();
            if (!$allowed || strlen($password) > 1024 || !$hasher->isPasswordValid($user, $password)) {
                $this->addFlash('error', 'Confirmation refusee ou limite atteinte.');
            } else {
                // Scope every mutation to the authenticated owner. No token hashes returned.
                $count = $action === 'all'
                    ? $conn->executeStatement('DELETE FROM vault_extension_session WHERE owner_id = :owner', ['owner'=>$owner])
                    : $conn->executeStatement('DELETE FROM vault_extension_session WHERE owner_id = :owner AND id = :id', ['owner'=>$owner,'id'=>$id]);
                // Do not reset the limiter: successful calls also count.
                $this->addFlash('success', sprintf('%d autorisation(s) d extension revoquee(s).', $count));
            }
            $response = $this->redirectToRoute('app_extension_sessions', [], 303);
        } else {
            $rows = $conn->fetchAllAssociative('SELECT id, expires_at FROM vault_extension_session WHERE owner_id = :owner AND expires_at > :now ORDER BY expires_at DESC LIMIT 200', ['owner'=>$owner,'now'=>time()]);
            $response = $this->render('security/extension_sessions.html.twig', ['rows'=>$rows]);
        }
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        return $response;
    }
}
