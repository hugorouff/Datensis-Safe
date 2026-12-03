<?php

declare(strict_types=1);
namespace App\Command;

use App\Security\VaultRotation;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name:'app:security:vault-rotation', description:'Export et application de rechiffrement hors ligne, maintenance obligatoire')]
final class VaultRotationCommand extends Command
{
    public function __construct(private readonly VaultRotation $rotation) { parent::__construct(); }
    protected function configure(): void
    {
        $this->addArgument('action', InputArgument::REQUIRED, 'export ou apply')
            ->addArgument('account', InputArgument::REQUIRED, 'UUID du compte')
            ->addArgument('file', InputArgument::REQUIRED, 'Fichier chiffre, jamais une phrase')
            ->addOption('maintenance-confirmed', null, InputOption::VALUE_NONE, 'Tous les processus et clients applicatifs sont arretes')
            ->addOption('sha256', null, InputOption::VALUE_REQUIRED, 'Empreinte SHA-256 du paquet, relevee sur le poste utilisateur')
            ->addOption('backup-confirmed', null, InputOption::VALUE_NONE, 'Sauvegarde complete restauree et verifiee sur une copie');
    }
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $action = $input->getArgument('action'); $id = $input->getArgument('account'); $file = $input->getArgument('file');
        if (!in_array($action,['export','apply'],true) || !is_string($id) || !preg_match('/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/D',$id) || !$input->getOption('maintenance-confirmed') || ($action === 'apply' && !$input->getOption('backup-confirmed'))) {
            $output->writeln('Action refusee : compte UUID, maintenance et sauvegarde verifiee requis.'); return Command::INVALID;
        }
        try {
            if ($action === 'export') {
                $data = VaultRotation::encode($this->rotation->snapshot($id));
                $old = umask(0077);
                try { $handle = fopen($file,'xb'); } finally { umask($old); }
                if ($handle === false) throw new \RuntimeException('Impossible de creer le fichier.');
                try { if (fwrite($handle,$data) !== strlen($data) || !fflush($handle)) throw new \RuntimeException('Export incomplet.'); }
                finally { fclose($handle); }
                $output->writeln('Export chiffre cree. Ne pas le partager.');
            } else {
                $size = filesize($file);
                if ($size === false || $size < 1 || $size > VaultRotation::MAX_BYTES) throw new \RuntimeException('Taille invalide.');
                $raw = file_get_contents($file, false, null, 0, VaultRotation::MAX_BYTES + 1);
                if (!is_string($raw) || strlen($raw) !== $size) throw new \RuntimeException('Fichier invalide.');
                $digest = $input->getOption('sha256');
                if (!is_string($digest) || !preg_match('/\A[a-f0-9]{64}\z/D',$digest) || !hash_equals(hash('sha256',$raw),$digest)) throw new \RuntimeException('Empreinte incorrecte.');
                $package = json_decode($raw,true,16,JSON_THROW_ON_ERROR);
                if (!is_array($package)) throw new \RuntimeException('Paquet invalide.');
                $result = $this->rotation->apply($id,$package);
                $output->writeln(VaultRotation::encode($result));
            }
            return Command::SUCCESS;
        } catch (\Throwable) {
            // No SQL, file paths, ciphertext or exception details in operational logs.
            $output->writeln('Operation refusee ou interrompue. Verifier le fichier, le compte, la revision et la sauvegarde. Aucun succes declare.');
            return Command::FAILURE;
        }
    }
}
