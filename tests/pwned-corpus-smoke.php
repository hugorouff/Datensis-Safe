<?php
declare(strict_types=1);
require __DIR__.'/../src/Security/CompromisedPassword.php';
use App\Security\CompromisedPassword;
function expect(bool $ok): void { if (!$ok) throw new RuntimeException('Unexpected corpus result'); }
$dir=sys_get_temp_dir().'/safe-pwned-test-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$hash=strtoupper(sha1('synthetic-test-password'));
$file=$dir.'/'.substr($hash,0,5).'.txt';
try {
    $service=new CompromisedPassword($dir);
    file_put_contents($file,substr($hash,5).":123\n");
    expect(str_contains($service->rejection('synthetic-test-password')??'', 'compromis'));
    file_put_contents($file,substr($hash,5).":0\n");
    expect($service->rejection('synthetic-test-password')===null);
    file_put_contents($file,"broken\n");
    expect(str_contains($service->rejection('synthetic-test-password')??'', 'indisponible'));
    expect((new CompromisedPassword('',null,'files','prod'))->rejection('x')!==null);
    expect((new CompromisedPassword('',null,'postgresql','prod'))->rejection('x')!==null);
    echo "Corpus file parsing and production fail-closed: OK\n";
} finally { @unlink($file); rmdir($dir); }
