<?php
declare(strict_types=1);
namespace App\Command;
use App\Security\CompromisedPassword;
use Doctrine\DBAL\Connection;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

#[AsCommand(name:'app:security:corpus-check', description:'Verifie la disponibilite et la detection du corpus HIBP')]
final class CorpusCheckCommand extends Command
{
    public function __construct(private readonly CompromisedPassword $checker, private readonly Connection $db, #[Autowire('%env(SAFE_PWNED_MODE)%')] private readonly string $mode) { parent::__construct(); }
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            if ($this->mode === 'postgresql') {
                $ready = $this->db->fetchOne('SELECT CASE WHEN ready THEN 1 ELSE 0 END FROM pwned.status WHERE id=1');
                if ((int)$ready !== 1 || (int)$this->db->fetchOne('SELECT COUNT(*) FROM pwned.ranges') !== 1048576) throw new \RuntimeException();
            }
            $blocked = $this->checker->rejection('password');
            if ($blocked === null || !str_contains($blocked,'compromis') || $this->checker->rejection(bin2hex(random_bytes(32))) !== null) throw new \RuntimeException();
            $output->writeln('OK : corpus disponible et recherche de controle validee.');
            return Command::SUCCESS;
        } catch (\Throwable) { $output->writeln('ERREUR : corpus indisponible, incomplet ou non configure.'); return Command::FAILURE; }
    }
}
