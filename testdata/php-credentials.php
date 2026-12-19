<?php

declare(strict_types=1);

use Illuminate\Encryption\Encrypter;
use Lukk\Passkeys\SpomkyWebAuthnCeremony;

require __DIR__.'/../../lukk/vendor/autoload.php';

// Generate a synthetic source row with the package's real verifier and serializer.
$registration = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
$ceremony = new SpomkyWebAuthnCeremony([
    'rp_name' => 'Lukk',
    'rp_id' => 'localhost',
    'origins' => ['http://localhost:8000'],
]);
$key = $ceremony->verifyRegistration('42', $registration['credential'], $registration['challenge']);
$cipher = new Encrypter($registration['testKey'], 'AES-256-CBC');
echo json_encode([
    'id' => $key->credentialId,
    'record' => $cipher->encryptString($key->publicKey),
    'seed' => $cipher->encryptString('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'),
    'password' => password_hash('password', PASSWORD_BCRYPT, ['cost' => 4]),
    'recovery' => password_hash('recovery', PASSWORD_BCRYPT, ['cost' => 4]),
], JSON_THROW_ON_ERROR);
