<?php
declare(strict_types=1);
namespace App\Command;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;

#[AsCommand(name: 'app:security:audit-mail', description: 'Rapport de controles techniques aux administrateurs actifs')]
final class SecurityAuditMailCommand extends Command
{
    public function __construct(private readonly EntityManagerInterface $em, private readonly MailerInterface $mailer,
        #[Autowire('%kernel.environment%')] private readonly string $environment,
        #[Autowire('%env(MAILER_DSN)%')] private readonly string $dsn,
        #[Autowire('%env(default:app.default_mailer_from:MAILER_FROM)%')] private readonly string $from) { parent::__construct(); }
    protected function configure(): void
    {
        $this->addArgument('report', InputArgument::REQUIRED, 'JSON produit par audit.py')
            ->addOption('send', null, InputOption::VALUE_NONE, 'Envoyer reellement par Brevo');
    }
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $path = (string)$input->getArgument('report');
            if (!is_file($path) || filesize($path) > 4000000) throw new \RuntimeException();
            $r = json_decode((string)file_get_contents($path), true, 32, JSON_THROW_ON_ERROR);
            if (!is_array($r) || ($r['schema'] ?? null) !== 1 || !is_array($r['checks'] ?? null) || !is_array($r['advisories'] ?? null)) throw new \RuntimeException();
            $date = $r['date'] ?? '';
            if (!is_string($date) || !preg_match('/\A[0-9T:+.Z-]{10,40}\z/D', $date)) throw new \RuntimeException();
            $lines = ['Datensis Safe - controles techniques', 'Date du rapport : '.$date, 'Ce rapport automatise ne constitue pas un audit independant.'];
            $scope = $r['scope'] ?? 'development';
            if (!in_array($scope,['development','production'],true)) throw new \RuntimeException();
            $lines[] = 'Environnement : '.$scope;
            $allowed = ['generator','passkey_readiness','composer','container_prod','twig','yaml','platform','mapping','migrations','schema_sync','extension','corpus','crypto_extensions'];
            if ($scope === 'development') $allowed[] = 'container_dev';
            $failed = false;
            foreach ($allowed as $key) {
                $status = $r['checks'][$key] ?? 'ERROR';
                if (!in_array($status, ['PASS','FAIL','ERROR'], true)) $status = 'ERROR';
                $lines[] = $key.' : '.$status;
                $failed = $failed || $status !== 'PASS';
            }
            $lines[] = in_array($r['checks']['composer'] ?? 'ERROR', ['PASS','FAIL'], true) ? 'Alertes Composer rapportées : '.count($r['advisories']) : 'Alertes Composer : inconnues (contrôle indisponible).';
            foreach ($r['advisories'] as $a) {
                if (!is_array($a)) throw new \RuntimeException();
                $package = $a['package'] ?? ''; $id = $a['id'] ?? ''; $severity = $a['severity'] ?? '';
                if (!is_string($package) || !preg_match('~\\A[a-z0-9_.-]+/[a-z0-9_.-]+\\z~D', $package) || !is_string($id) || !preg_match('~\\A[A-Za-z0-9-]{1,100}\\z~D', $id)) throw new \RuntimeException();
                if (!in_array($severity, ['critical','high','medium','low','unknown'], true)) $severity = 'unknown';
                $lines[] = $package.' | '.$id.' | '.$severity;
            }
            if (count($r['advisories']) > 0) $failed = true;
            $lines[] = 'Zéro connaissance, WebAuthn, migration réelle et audit tiers : non validés par ce contrôle.';
            $body = implode("\n", $lines);
            if (!$input->getOption('send')) { $output->writeln($body, OutputInterface::OUTPUT_RAW); return $failed ? Command::FAILURE : Command::SUCCESS; }
            if ($this->environment !== 'prod' || $scope !== 'production') throw new \RuntimeException();
            $timestamp = (new \DateTimeImmutable($date))->getTimestamp();
            if ($timestamp > time()+60 || $timestamp < time()-3600) throw new \RuntimeException();
            if (!str_starts_with($this->dsn, 'brevo+api://') || !filter_var($this->from, FILTER_VALIDATE_EMAIL) || str_ends_with($this->from, '.invalid')) throw new \RuntimeException();
            $recipients = [];
            foreach ($this->em->getRepository(User::class)->findAll() as $user) {
                if (!$user->isDisabled() && in_array('ROLE_ADMIN', $user->getRoles(), true) && filter_var($user->getEmail(), FILTER_VALIDATE_EMAIL)) $recipients[strtolower($user->getEmail())] = $user->getEmail();
            }
            if (!$recipients) throw new \RuntimeException();
            $errors = 0;
            foreach ($recipients as $recipient) {
                try {
                    $html = '<h2>Datensis Safe — contrôles techniques</h2><pre style="white-space:pre-wrap">'.htmlspecialchars($body, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</pre>';
                    $this->mailer->send((new Email())->from($this->from)->to($recipient)->subject('Datensis Safe - Audit technique - '.($failed ? 'ALERTE' : 'OK'))->text($body)->html($html));
                } catch (\Throwable) { ++$errors; }
            }
            $output->writeln(sprintf('Rapports acceptes par le transport : %d ; erreurs : %d.', count($recipients)-$errors, $errors));
            return ($failed || $errors) ? Command::FAILURE : Command::SUCCESS;
        } catch (\Throwable) { $output->writeln('<error>Rapport invalide, administrateur absent ou transport indisponible. Aucun detail sensible affiche.</error>'); return Command::FAILURE; }
    }
}
