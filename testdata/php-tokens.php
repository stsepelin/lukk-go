<?php

declare(strict_types=1);

use Illuminate\Support\Str;
use Lukk\Contracts\Denylist;
use Lukk\Support\Abilities;
use Lukk\Support\TokenContext;
use Lukk\Tokens\Jwt\FirebaseTokenIssuer;
use Lukk\Tokens\Jwt\FirebaseTokenVerifier;
use Lukk\Tokens\Jwt\KeyRing;

require __DIR__.'/../../lukk/vendor/autoload.php';

// Fresh test credentials travel through process pipes only.
$input = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
$config = $input['config'];
$ring = new KeyRing($config);
$result = ['jwks' => $ring->jwks()];

// The PHP package publishes P-521 coordinates. Its JWT dependency does
// not implement ES512 signing or verification.
if ($config['algorithm'] !== 'ES512') {
    $denies = new class implements Denylist
    {
        public function revokeJti(string $jti, int $ttlSeconds): void {}

        public function revokeFamily(string $familyId, int $ttlSeconds): void {}

        public function has(string $type, string $id): bool
        {
            return false;
        }

        public function hasAny(array $types): bool
        {
            return false;
        }
    };
    $verified = (new FirebaseTokenVerifier($config, $denies))->verify($input['token']);
    if ($verified === null || $verified->sub !== '1' || $verified->scope !== 'orders.read'
        || $verified->pin !== true || $verified->tenant !== 'shop' || $verified->fid !== $input['family']) {
        throw new RuntimeException('Unexpected Go access claims');
    }

    $issued = (new FirebaseTokenIssuer($config))->accessToken(
        new TokenContext('api', '1', $input['family'], true),
        ['tenant' => 'shop', 'amr' => ['pwd']],
        Abilities::fromArray(['orders.read']),
    );
    $result['token'] = $issued['token'];

    $result['independent'] = (new FirebaseTokenIssuer($config))->accessToken(
        new TokenContext('api', '1', (string) Str::uuid(), true),
        ['amr' => ['pwd']],
        Abilities::fromArray(['orders.read']),
    )['token'];

    // Exercise the non-string IDs accepted by PHP's verify-only topology.
    $key = $ring->signingKey();
    $result['external'] = $ring->codec()::encode([
        'iss' => $config['issuer'], 'aud' => 7, 'sub' => 'external',
        'fid' => 4242, 'jti' => 9007199254740993, 'exp' => time() + 600,
    ], $key['key'], $config['algorithm'], keyId: $key['kid'], head: ['typ' => 'at+jwt']);
    $verifier = new FirebaseTokenVerifier(['audience' => [7]] + $config, $denies);
    if ($verifier->verify($result['external']) === null) {
        throw new RuntimeException('Unexpected PHP refusal of numeric IDs');
    }
}
echo json_encode($result, JSON_THROW_ON_ERROR);
