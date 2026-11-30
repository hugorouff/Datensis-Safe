<?php

declare(strict_types=1);

namespace App\Security;

use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\Address;

final class EmailOtpSender
{
    public function __construct(
        private readonly MailerInterface $mailer,
        private readonly string $brevoDsn,
        private readonly string $from,
    ) {}

    public function send(string $recipient, string $code): void
    {
        // Ne jamais accorder l'acces si le transport est null://null (aucun envoi reel).
        if (!str_starts_with($this->brevoDsn, 'brevo+api://') || (!filter_var($this->from, FILTER_VALIDATE_EMAIL) || str_ends_with($this->from, '.invalid'))) {
            throw new \RuntimeException('Brevo non configure. Definir MAILER_DSN et MAILER_FROM dans .env.local.');
        }
        $email = (new Email())
            ->from(new Address($this->from, 'Datensis Safe'))
            ->to($recipient)
            ->subject('Datensis Safe - Votre code de verification')
            ->text("Votre code de verification Datensis Safe est : {$code}\n\nCe code expire dans 5 minutes.\nSi vous n'avez pas demande de code, ignorez ce message.\nNe communiquez jamais ce code.");
        $safeCode = htmlspecialchars($code, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $email->html(<<<HTML
<!doctype html><html lang="fr"><body style="margin:0;background:#f0f5f4;font-family:Arial,sans-serif;color:#173c42">
<table role="presentation" width="100%" cellspacing="0" cellpadding="20"><tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#ffffff;border-radius:16px;overflow:hidden">
<tr><td style="background:#00778b;color:#ffffff;padding:26px;font-size:24px;font-weight:bold">Datensis <span style="color:#bce8d4">Safe</span></td></tr>
<tr><td style="padding:32px"><p style="font-size:12px;font-weight:bold;color:#00778b">SÉCURITÉ DE VOTRE COMPTE</p><h1 style="font-size:24px">Confirmez votre connexion</h1><p>Votre mot de passe a été vérifié. Saisissez ce code dans Datensis Safe pour continuer.</p>
<div style="background:#e8f4ef;border-radius:12px;padding:24px;text-align:center;font-size:36px;font-weight:bold;letter-spacing:7px;color:#00778b">{$safeCode}</div>
<p style="font-size:14px">Ce code est valable pendant <strong>5 minutes</strong> et ne peut être utilisé qu'une fois.</p><p style="font-size:14px;color:#52686c">Si vous n'êtes pas à l'origine de cette connexion, ignorez ce message. Ne communiquez jamais ce code.</p></td></tr>
<tr><td style="border-top:1px solid #dce8e5;padding:20px 32px;font-size:12px;color:#52686c">Datensis Safe · Message automatique de sécurité</td></tr></table></td></tr></table></body></html>
HTML);
        $this->mailer->send($email);
    }
}
