<?php
require __DIR__.'/../vendor/autoload.php';
use App\Entity\User;
use App\Service\PasswordResetToken;
function check(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
$user = new User('11111111-2222-4333-8444-555555555555', 'test@example.invalid');
$user->setPasswordHash('old-hash');
$service = new PasswordResetToken('test-secret');
$now = 1800000000;
$token = $service->issue($user, $now);
check($service->valid($token, $user, $now), 'valid token rejected');
check(!$service->valid($token, $user, $now+900), 'expired token accepted');
check(!$service->valid(substr($token,0,-1).(str_ends_with($token,'a')?'b':'a'), $user, $now), 'tampered token accepted');
check(!$service->valid($token, new User('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','other@example.invalid'), $now), 'wrong user accepted');
check(!(new PasswordResetToken('other-secret'))->valid($token,$user,$now), 'wrong secret accepted');
$user->setEmail('changed@example.invalid');
check(!$service->valid($token,$user,$now),'changed email accepted');
$user->setEmail('test@example.invalid');
$user->setPasswordHash('new-hash');
check(!$service->valid($token, $user, $now), 'used token accepted');
echo "OK: validité, expiration, intégrité, compte, adresse, secret et invalidation après changement.\n";
