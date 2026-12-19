<?php

declare(strict_types=1);

// Only the synthetic token and JWKS fixtures are eligible. Key material,
// signatures and encoded JWTs never leave the instrumented PHP process.
if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run the case observer on a private testbench.');
}

file_put_contents('tests/Pest.php', <<<'HELPERS'

function lukkTokenFixture(bool $jwks = false): bool
{
    $case = \Pest\TestSuite::getInstance()->test;
    if (!$case) {
        return false;
    }

    return in_array($case::class, $jwks
        ? ['P\Tests\Unit\AsymmetricTokenTest', 'P\Tests\Feature\JwksTest', 'P\Tests\Isolated\MultiGuardTest']
        : ['P\Tests\Unit\TokenTest', 'P\Tests\Unit\AsymmetricTokenTest'], true);
}

function lukkTokenConfig(array $config): array
{
    return [
        'algorithm' => (string) ($config['algorithm'] ?? 'HS256'),
        'issuer' => $config['issuer'] ?? null,
        'audience' => implode(',', (array) ($config['audience'] ?? [])),
        'kid' => (string) ($config['keys']['active'] ?? ''),
        'ttl' => $config['access_ttl'] ?? null,
        'leeway' => $config['leeway'] ?? null,
    ];
}

function lukkTokenParts(string $jwt): array
{
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        return [null, null];
    }
    $decode = fn ($part) => json_decode(base64_decode(strtr($part, '-_', '+/')), flags: JSON_THROW_ON_ERROR);
    return [$decode($parts[0]), $decode($parts[1])];
}

function lukkJwkShape(array $set): array
{
    $keys = [];
    foreach ($set['keys'] as $jwk) {
        $shape = array_intersect_key($jwk, array_flip(['kid', 'alg', 'use', 'kty', 'crv']));
        foreach (['n', 'e', 'x', 'y'] as $member) {
            if (isset($jwk[$member])) {
                $shape[$member] = preg_match('/^[a-zA-Z0-9_-]+$/D', $jwk[$member])
                    ? strlen(base64_decode(strtr($jwk[$member], '-_', '+/'), true)) : -1;
            }
        }
        $keys[] = $shape;
    }
    return $keys;
}
HELPERS, FILE_APPEND);

// Wrap only the private copies. Preserve the original invocation and return.
function observeTokenMethod(string $class, string $method, string $body): void
{
    $file = "src/$class.php";
    $source = preg_replace_callback('/public function '.$method.'\([^\n]*\): [^\n]+\n    \{/', static function ($matches) use ($method, $body) {
        $original = str_replace("function $method(", "function observed_$method(", $matches[0]);
        return $matches[0]."\n        \$result = \$this->observed_{$method}(...func_get_args());\n".
            $body."\n        return \$result;\n    }\n\n    ".$original;
    }, file_get_contents($file), -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Expected one $class::$method, found $changes");
    }
    file_put_contents($file, $source);
}

observeTokenMethod('Tokens/Jwt/FirebaseTokenIssuer', 'accessToken', <<<'CODE'
        if (\lukkTokenFixture()) {
            [$head, $body] = \lukkTokenParts($result['token']);
            if (isset($head->kid)) {
                // Relate the issuer to a later verifier by key identity only.
                $GLOBALS['lukkFixtureIssuers'][$result['jti']] = $this->keys->publicKeys()[$head->kid];
            }
            $input = \lukkTokenConfig($this->config);
            $input['subject'] = (string) $context->userId;
            $input['claims'] = (object) array_intersect_key($claims, array_flip(['sub', 'roles']));
            \lukkObserve('tokenMint', $input, [
                $head->alg, $head->typ, $head->kid ?? null, $body->iss, $body->aud, $body->sub,
                $body->roles ?? null, $body->nbf === $body->iat, $body->exp - $body->iat, $result['expires_in'],
            ]);
        }
CODE);

observeTokenMethod('Tokens/Jwt/FirebaseTokenVerifier', 'verify', <<<'CODE'
        if (\lukkTokenFixture()) {
            [$head, $body] = \lukkTokenParts($jwt);
            $input = \lukkTokenConfig($this->config);
            $input['now'] = \Firebase\JWT\JWT::$timestamp ?? time();
            $input['header'] = (object) array_intersect_key((array) $head, array_flip(['alg', 'typ', 'kid', 'crit']));
            $payload = array_intersect_key((array) $body, array_flip(['iss', 'aud', 'sub', 'jti', 'fid', 'exp', 'iat', 'nbf']));
            $input['denied'] = false;
            if (is_scalar($payload['jti'] ?? null)) {
                $input['denied'] = $this->denylist->has('jti', (string) $payload['jti']);
            }
            if (!$this->keys->isSymmetric()) {
                $public = $this->keys->publicKeys();
                $input['kids'] = array_map('strval', array_keys($public));
                $issuer = $GLOBALS['lukkFixtureIssuers'][$payload['jti'] ?? ''] ?? null;
                $input['different'] = $issuer !== null && isset($public[$head->kid]) && $public[$head->kid] !== $issuer;
            }
            foreach (['jti', 'fid'] as $id) {
                if (isset($payload[$id]) && is_string($payload[$id]) && $payload[$id] !== '') {
                    $payload[$id] = $id;
                }
            }
            $input['payload'] = (object) $payload;
            \lukkObserve('tokenVerify', $input, $result?->sub);
        }
CODE);

observeTokenMethod('Tokens/Jwt/KeyRing', 'jwks', <<<'CODE'
        if (\lukkTokenFixture(true)) {
            $input = ['algorithm' => $this->algorithm(), 'public' => []];
            foreach ($this->isSymmetric() ? [] : $this->publicKeys() as $kid => $pem) {
                $key = @openssl_pkey_get_public($pem);
                $details = $key ? openssl_pkey_get_details($key) : [];
                $input['public'][] = [(string) $kid, $details['ec']['curve_name'] ?? (isset($details['rsa']) ? 'rsa' : 'invalid')];
            }
            \lukkObserve('tokenJWKS', $input, \lukkJwkShape($result));
        }
CODE);

observeTokenMethod('Http/Controllers/JwksController', '__invoke', <<<'CODE'
        if (\lukkTokenFixture(true)) {
            \lukkObserve('tokenJWKS', ['headers' => true], [
                $result->headers->get('Content-Type'), $result->headers->getCacheControlDirective('public'),
                $result->headers->getCacheControlDirective('max-age'),
            ]);
        }
CODE);

observeTokenMethod('Tokens/Jwt/FirebaseTokenIssuer', 'newRefreshSecret', <<<'CODE'
        if (\lukkTokenFixture() && str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '', '/Unit/TokenTest.php')) {
            static $previous = null;
            if ($previous !== null) {
                \lukkObserve('tokenMint', ['refresh' => true], [
                    strlen($result), preg_match('/^[a-f0-9]+$/D', $result) === 1,
                    $previous !== hash('sha256', $result),
                ]);
            }
            $previous = hash('sha256', $result);
        }
CODE);

// Compare repeated direct verification-key lookups on the same ring.
observeTokenMethod('Tokens/Jwt/KeyRing', 'verificationKeys', <<<'CODE'
        if (\lukkTokenFixture() && str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '', '/Unit/AsymmetricTokenTest.php')) {
            static $seen = null;
            $seen ??= new \WeakMap;
            if (isset($seen[$this])) {
                \lukkObserve('tokenKey', ['algorithm' => $this->algorithm(), 'source' => 'reuse'], $seen[$this] === $result);
            }
            $seen[$this] = $result;
        }
CODE);

// KeyRing accepts a PHP map of optional verification files. The Go CLI
// accepts a single active public key, so compare only its bare PEM form.
observeTokenMethod('Tokens/Jwt/KeyRing', 'publicKeys', <<<'CODE'
        if (\lukkTokenFixture() && str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '', '/Unit/AsymmetricTokenTest.php')) {
            $public = $this->config['keys']['public'] ?? [];
            if (is_array($public) && (isset($public['denied']) || isset($public['missing']))) {
                $sources = array_map(fn ($value) => match (true) {
                    $value === null => 'unset', $value === '' => 'empty',
                    str_starts_with($value, '@lukk-unreadable:') => 'unreadable',
                    str_starts_with($value, '@') => 'missing', default => 'inline',
                }, $public);
                \lukkObserve('publicSources', $sources, array_keys($result));
            }
        }
        if (\lukkTokenFixture() && is_string($this->config['keys']['public'] ?? null)) {
            \lukkObserve('tokenKey', ['algorithm' => $this->algorithm(), 'source' => 'bare'], array_values($result) === [$this->config['keys']['public']]);
        }
CODE);

// Observe direct signing settings including the original exception path.
// Only enum values cross the boundary. Never export a secret, path or message.
$file = 'src/Tokens/Jwt/KeyRing.php';
$source = str_replace("    public function signingKey(): array\n    {", <<<'CODE'
    public function signingKey(): array
    {
        if (!\lukkTokenFixture() || !str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '', '/Unit/AsymmetricTokenTest.php')) {
            return $this->observed_signingKey();
        }
        if (!isset($this->config['keys'])) {
            return $this->observed_signingKey();
        }
        $keys = $this->config['keys'];
        // PHP allows removing the default active field entirely, and a
        // map that lacks that ID. Neither has a standalone Go equivalent.
        if (!isset($keys['active']) || ($keys['active'] !== '' && !array_key_exists($keys['active'], $keys['public']))) {
            return $this->observed_signingKey();
        }
        $pass = $keys['passphrase'] ?? null;
        $input = [
            'algorithm' => $this->algorithm(), 'kid' => (string) $keys['active'],
            'source' => match (true) {
                ($keys['private'] ?? '') === '' => 'missing',
                str_starts_with($keys['private'], '@') => 'unreadable',
                str_contains($keys['private'], 'ENCRYPTED PRIVATE KEY') => 'encrypted',
                default => 'inline',
            },
            'passwordKind' => match (true) {
                $pass === null => 'omitted', $pass === '' => 'empty',
                is_int($pass) => 'numeric', default => 'text',
            },
        ];
        try {
            $signing = $this->observed_signingKey();
        } catch (\InvalidArgumentException $e) {
            $outcome = match (true) {
                str_contains($e->getMessage(), 'keys.active') => 'active',
                str_contains($e->getMessage(), 'Could not read') => 'unreadable',
                default => 'invalid',
            };
            \lukkObserve('tokenKey', $input, $outcome);
            throw $e;
        }
        \lukkObserve('tokenKey', $input, $signing['key'] === '' ? 'missing' : 'loaded');
        return $signing;
    }

    private function observed_signingKey(): array
    {
CODE, file_get_contents($file), $changes);
if ($changes !== 1) {
    throw new RuntimeException("Expected one KeyRing signing method, found $changes");
}
file_put_contents($file, $source);

// Exercise key rings with optional public sources. Describe the type of
// each fixture entry, never the contents or paths from PHP.
$file = 'tests/Unit/AsymmetricTokenTest.php';
$source = file_get_contents($file);
$source = str_replace("unset(\$config['keys']['active']);", <<<'CODE'
unset($config['keys']['active']);
    try {
        (new KeyRing($config))->signingKey();
        lukkObserve('missingActive', null, false);
    } catch (InvalidArgumentException $e) {
        lukkObserve('missingActive', null, str_contains($e->getMessage(), 'active'));
    }
CODE, $source, $matches);
if ($matches !== 1) {
    throw new RuntimeException('Unexpected active key fixture.');
}
file_put_contents($file, $source);
