<?php
declare(strict_types=1);
namespace App\Command;
use App\Security\PasskeyService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name:'app:security:passkey-check', description:'Controle de preparation WebAuthn, sans authentification reelle')]
final class PasskeyCheckCommand extends Command
{
    public function __construct(private readonly PasskeyService $passkeys) { parent::__construct(); }
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (!$this->passkeys->available()) {
            $output->writeln('WebAuthn desactive, origine invalide ou bibliotheque absente.');
            return Command::FAILURE;
        }
        try {
            $this->passkeys->checkReadiness();
            $output->writeln('OK : configuration, bibliotheque et table disponibles. Ceremonie reelle non testee.');
            return Command::SUCCESS;
        } catch (\Throwable) {
            $output->writeln('ERREUR : verification WebAuthn impossible.');
            return Command::FAILURE;
        }
    }
}
