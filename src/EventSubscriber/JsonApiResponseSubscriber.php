<?php

declare(strict_types=1);
namespace App\EventSubscriber;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/** Never return a login page or a Symfony HTML exception to a JSON client. */
#[AsEventListener(event: KernelEvents::RESPONSE, priority: 64)]
final class JsonApiResponseSubscriber
{
    public function __invoke(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) return;
        $request=$event->getRequest(); $path=$request->getPathInfo();
        if (!str_starts_with($path,'/api/') && !in_array($path,['/auth/session','/2fa/send','/2fa/verify','/2fa/lock'],true)
            && !preg_match('#^/contribute/[^/]+/(consent|verify|submit)$#D',$path)) return;
        $old=$event->getResponse(); $status=$old->getStatusCode();
        if (in_array($status,[204,304],true) || str_contains(strtolower((string)$old->headers->get('Content-Type')),'json')) return;
        if ($old->isRedirection()) { $status=401; }
        elseif ($status<400) { $status=502; }
        $message=match($status) {
            401=>'Session expirée : reconnectez-vous.', 403=>'Accès refusé ou session non vérifiée.', 404=>'Route ou ressource introuvable.',
            405=>'Méthode HTTP non autorisée.', 413=>'Requête trop volumineuse.', 429=>'Trop de requêtes. Réessayez plus tard.',
            default=>$status>=500?'Erreur serveur : consultez les journaux Symfony ou du reverse proxy.':'Requête refusée.',
        };
        $response=new JsonResponse(['error'=>$message,'code'=>'NON_JSON_RESPONSE','status'=>$status],$status);
        foreach ($old->headers->all() as $name=>$values) {
            if (in_array(strtolower($name),['allow','retry-after','www-authenticate','vary'],true)||str_starts_with(strtolower($name),'access-control-')) $response->headers->set($name,$values);
        }
        foreach ($old->headers->getCookies() as $cookie) $response->headers->setCookie($cookie);
        $response->headers->set('Cache-Control','no-store, private');
        $event->setResponse($response);
    }
}
