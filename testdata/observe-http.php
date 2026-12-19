<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

(function () {
    // Capture the values asserted by the fixture. The assertion still runs
    // against the same value and each request executes exactly once.
    $patch = static function (string $name, array $pairs): void {
        $path = "tests/{$name}Test.php";
        $src = file_get_contents($path);
        foreach ($pairs as $before => $after) {
            $src = str_replace($before, $after, $src, $count);
            if ($count !== 1) {
                throw new RuntimeException("Changed HTTP fixture {$name}: {$before}");
            }
        }
        file_put_contents($path, $src);
    };
    $patch('Feature/RetryAfter', [
        "expect(RetryableValidationException::withMessages(['x' => ['y']])->retryAfter(0)" => <<<'CODE'
foreach ([0, -5, 2, null] as $wait) {
        $failure = RetryableValidationException::withMessages(['x' => ['y']]);
        if ($wait !== null) {
            $failure->retryAfter($wait);
        }
        lukkObserve('retryWindow', $wait, $failure->retryAfter);
    }
    expect(RetryableValidationException::withMessages(['x' => ['y']])->retryAfter(0)
CODE,
        '$this->post(\'/probe/retry\')->assertStatus(429)' => '$custom = $this->post(\'/probe/retry\')->assertStatus(429)',
        '$this->post(\'/probe/plain\')->assertStatus(429)->assertHeader(\'Retry-After\', \'30\');' => <<<'CODE'
$plain = $this->post('/probe/plain')->assertStatus(429)->assertHeader('Retry-After', '30');
    lukkObserve('retryHeader', [30, '7'], [$plain->headers->get('Retry-After'), $custom->headers->get('Retry-After')]);
CODE,
    ]);
    $patch('Feature/AuthEndpoints', [
        'expect($this->getJson(\'/auth/jwks\')->assertOk()->headers->has(' => 'expect($has = $this->getJson(\'/auth/jwks\')->assertOk()->headers->has(',
        '$this->getJson(\'/auth/teapot\')->assertUnauthorized()' => '$response = $this->getJson(\'/auth/teapot\')->assertUnauthorized()',
        "->assertHeader('WWW-Authenticate', 'Basic realm=\"host\"');" => <<<'CODE'
->assertHeader('WWW-Authenticate', 'Basic realm="host"');
    lukkObserve('customChallenge', 'Basic realm="host"', [$has, $response->headers->get('WWW-Authenticate')]);
CODE,
    ]);
    $patch('Feature/Abilities', [
        '$this->getJson(\'/_test/naked\')->assertStatus(401);' =>
            'lukkObserve("guestGate", "orders.read", $this->getJson(\'/_test/naked\')->assertStatus(401)->status());',
        "expect(notNull(\$repo->findByHashForUpdate(hash('sha256', 'a')))->scope)->toBe('')" =>
            "expect(\$empty = notNull(\$repo->findByHashForUpdate(hash('sha256', 'a')))->scope)->toBe('')",
        "->and(notNull(\$repo->findByHashForUpdate(hash('sha256', 'b')))->scope)->toBeNull();" => <<<'CODE'
->and($derived = notNull($repo->findByHashForUpdate(hash('sha256', 'b')))->scope)->toBeNull();
    lukkObserve('storedGrant', [[], null], [$empty, $derived]);
CODE,
    ]);
    $patch('Unit/NonVerifyingUser', [
        "expect(\$response->getContent())->toBe('passed');" => <<<'CODE'
expect($response->getContent())->toBe('passed');
    lukkObserve('plainGate', null, $response->getContent());
CODE,
        'expect($response->getStatusCode())->toBe(202);' => <<<'CODE'
expect($response->getStatusCode())->toBe(202);
    lukkObserve('plainResend', null, $response->getStatusCode());
CODE,
    ]);
    $patch('Unit/VerifyEmailRequest', [
        'expect(DB::getQueryLog())->toHaveCount(1);' => <<<'CODE'
expect(DB::getQueryLog())->toHaveCount(1);
    lukkObserve('verificationLookups', null, count(DB::getQueryLog()));
CODE,
        'expect(verifyRequestFor($user->getKey())->verifiable())->toBeNull();' =>
            'expect($user = verifyRequestFor($user->getKey())->verifiable())->toBeNull(); lukkObserve("missingVerifier", null, $user === null);',
    ]);
    $patch('Feature/Logout', [
        'expect($logout)->not->toContain(\'auth:api\')' => <<<'CODE'
lukkObserve('logoutGate', null, [in_array('auth:api', $logout, true), collect($logout)->contains(fn ($m) => is_string($m) && str_starts_with($m, 'throttle:'))]);
    expect($logout)->not->toContain('auth:api')
CODE,
    ]);
    $patch('Feature/TwoFactor', [
        "    \$user->forceFill(['two_factor_recovery_codes' => '5'])->save();" => <<<'CODE'
    $user->forceFill(['two_factor_recovery_codes' => '5'])->save();
    lukkObserve('malformedRecovery', '5', $user->recoveryCodesRemaining());
CODE,
    ]);
    $patch('Feature/PasswordStepUpLevel', [
        "    app(EnsurePasswordStepUpMeetsAccountLevel::class)(Request::create('/auth/confirm-password', 'POST'), \$user);" => <<<'CODE'
    $result = app(EnsurePasswordStepUpMeetsAccountLevel::class)(Request::create('/auth/confirm-password', 'POST'), $user);
    lukkObserve('tokenlessLevel', null, $result === null);
CODE,
    ]);
    $patch('Unit/TestSuiteLayout', [
        'expect($listed)->toEqualCanonicalizing(array_keys($holdingTests))' => <<<'CODE'
lukkObserve('suiteLayout', null, array_diff(array_keys($holdingTests), $listed) === []);
    expect($listed)->toEqualCanonicalizing(array_keys($holdingTests))
CODE,
    ]);
})();
