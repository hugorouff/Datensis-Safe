<?php

declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use App\Entity\User;
use App\Security\TrustedDevice;

function check(bool $ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo "OK: $label\n";
}
$service = new TrustedDevice('test-secret-only');
$first = new User('00000000-0000-4000-8000-000000000001', 'one@example.invalid');
$second = new User('00000000-0000-4000-8000-000000000002', 'two@example.invalid');
$first->setPasswordHash('hash-one');
$second->setPasswordHash('hash-two');
$now = 1800000000;
$token = $service->issue($first, 'web', $now);
check($service->valid($first, 'web', $token, $now), 'valid token');
check($service->valid($first, 'web', $token, $now + TrustedDevice::TTL-1), 'valid until configured TTL');
check(!$service->valid($first, 'web', $token, $now + TrustedDevice::TTL), 'expired at configured TTL');
check(!$service->valid($second, 'web', $token, $now), 'different account rejected');
check(!$service->valid($first, 'extension', $token, $now), 'different channel rejected');
check(!$service->valid($first, 'web', $token.'0', $now), 'tampered token rejected');
$first->setPasswordHash('changed-hash');
check(!$service->valid($first, 'web', $token, $now), 'password change revokes trust');
$token = $service->issue($first, 'web', $now);
$first->grantAdmin();
check(!$service->valid($first, 'web', $token, $now), 'role change revokes trust');

$token = $service->issue($first, 'web', $now);
$first->initializeVault(base64_encode(str_repeat('a',16)), 'test-check', 1);
check(!$service->valid($first, 'web', $token, $now), 'initialization revokes previous trust');
$token = $service->issue($first, 'web', $now);
$first->replaceVaultMetadata(base64_encode(str_repeat('b',16)), 'test-check-2', 2);
check(!$service->valid($first, 'web', $token, $now), 'vault rotation revokes previous trust');
