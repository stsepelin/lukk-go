<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Only edit the named fixture, keeping its original assertions. Never call
// a mutating action twice. Values below are public metadata and predicates.
file_put_contents('tests/Pest.php', <<<'CODE'

function lukkAccountCheck(string $kind, mixed $result, mixed $options = null): void
{
    lukkObserve('accountPolicy', [$kind, $options], $result);
}

function lukkAccountRefusal(string $kind, Closure $call, mixed $options = null): mixed
{
    try {
        return $call();
    } catch (Throwable $e) {
        $reason = $e instanceof \Illuminate\Validation\ValidationException
            ? [$e->status, array_keys($e->errors())] : [$e instanceof RuntimeException];
        lukkAccountCheck($kind, $reason, $options);
        throw $e;
    }
}
CODE, FILE_APPEND);

(function (): void {
    $fixture = static function (string $file, string $test, array $edits, string $after = ''): void {
        $path = "tests/{$file}Test.php";
        $source = file_get_contents($path);
        $prefix = preg_quote("it('".str_replace("'", "\\'", $test), '/');
        if (!preg_match('/^( *)'.$prefix.'/m', $source, $match, PREG_OFFSET_CAPTURE)) {
            throw new RuntimeException("Missing account test: $file / $test");
        }
        // Match the test's own closing line, skipping nested fixture closures.
        $start = $match[0][1];
        $indent = $match[1][0];
        if (!preg_match('/^'.$indent.'}\)(?:;|->with\()/m', $source, $end, PREG_OFFSET_CAPTURE, $start)) {
            throw new RuntimeException("Unclosed account test: $file / $test");
        }
        $length = $end[0][1] - $start;
        $block = substr($source, $start, $length);
        foreach ($edits as $before => $replacement) {
            $block = str_replace($before, $replacement, $block, $matched);
            if (!$matched) {
                throw new RuntimeException("Missing account observation: $file / $test / $before");
            }
        }
        file_put_contents($path, substr_replace($source, $block.$after."\n", $start, $length));
    };

    $fixture('Feature/TwoFactor', 'clamps the TOTP window', [
        'expect(app(TwoFactorProvider::class)->verify($secret, $far))' => 'expect($outside = app(TwoFactorProvider::class)->verify($secret, $far))',
        '->and(app(TwoFactorProvider::class)->verify($secret, $near))' => '->and($inside = app(TwoFactorProvider::class)->verify($secret, $near))',
    ], 'lukkAccountCheck("otpWindow", [$outside, $inside], config("lukk.two_factor.window"));');
    $fixture('Feature/TwoFactor', 'hides the two-factor secret', [], <<<'CODE'
    lukkAccountCheck('factorPrivacy', [array_key_exists('two_factor_secret', $array), array_key_exists('two_factor_recovery_codes', $array)]);
CODE);
    foreach ([
        'refuses a TOTP code when the real secret' => 'corrupt',
        'refuses a challenge when the second-factor secret' => 'unreadable',
        'refuses an EMPTY secret' => 'empty',
        'refuses to CONFIRM enrolment on an empty' => 'emptyConfirm',
    ] as $test => $mode) {
        $fixture('Feature/TwoFactor', $test, [
            'fn () => app(' => "fn () => lukkAccountRefusal('factor', fn () => app(",
            "))\n        ->toThrow(ValidationException::class)" => "), '$mode'))\n        ->toThrow(ValidationException::class)",
        ]);
    }

    $fixture('Unit/ChallengeTwoFactor', 'refuses a valid code', [], 'lukkAccountCheck("factor", [$e->status, array_keys($e->errors())], "pending");');
    foreach (['refuses an account that no longer' => 'deleted', 'refuses a user model' => 'absent'] as $test => $mode) {
        $fixture('Unit/ChallengeTwoFactor', $test, [
            'expect(challengeRefusal(' => 'expect(($e = challengeRefusal(',
            '->errors()' => ')->errors()',
        ], 'lukkAccountCheck("factor", [$e->status, array_keys($e->errors())], "'.$mode.'");');
    }
    $fixture('Unit/RecoveryCode', 'generates two', [], <<<'CODE'
    lukkAccountCheck('recoveryFormat', [count(array_unique($codes)), count(preg_grep('/^[A-Za-z0-9]{10}-[A-Za-z0-9]{10}$/D', $codes))], count($codes));
CODE);

    $fixture('Unit/RecoveryCodes', 'reads and spends a set stored as a JSON object', [
        'expect($user->recoveryCodesRemaining())' => 'expect($before = $user->recoveryCodesRemaining())',
        '->and($user->useRecoveryCode(' => '->and($spent = $user->useRecoveryCode(',
    ], 'lukkAccountCheck("recoverySpend", [$before, $spent, $user->recoveryCodesRemaining()]);');

    $fixture('Feature/BcryptLength', 'answers false, not a TypeError', [
        'expect(HashablePassword::verifiesOnlyInPart(' => 'expect($partial = HashablePassword::verifiesOnlyInPart(',
    ], 'lukkAccountCheck("noPassword", $partial);');
    $fixture('Feature/PasswordNormalization', 'normalizes to NFKC', [], <<<'CODE'
    // Forward only the equality predicates for these known synthetic spellings.
    lukkAccountCheck('nfkc', [
        HashablePassword::normalize(DECOMPOSED) === COMPOSED,
        HashablePassword::normalize(COMPOSED) === COMPOSED,
        HashablePassword::normalize("pass\u{FF11}") === 'pass1',
        HashablePassword::normalize('plain-ascii') === 'plain-ascii',
        HashablePassword::normalize('') === '',
        HashablePassword::normalize("bad\xFFbytes") === "bad\xFFbytes",
    ]);
CODE);
    $fixture('Feature/PasswordNormalization', 'tries a password as typed', [], <<<'CODE'
    lukkAccountCheck('spellings', [HashablePassword::spellings(DECOMPOSED) === [DECOMPOSED, COMPOSED],
        HashablePassword::spellings(COMPOSED) === [COMPOSED], HashablePassword::spellings("bad\xFFbytes") === ["bad\xFFbytes"]]);
CODE);
    $fixture('Feature/PasswordNormalization', 'fails closed on a hash the hasher refuses', [
        'expect(HashablePassword::verified(' => 'expect($accepted = HashablePassword::verified(',
        '->and($users->tried)' => '->and($attempts = $users->tried)',
        "->and(HashablePassword::verified(\$users, new User, ['email' => 'other@y.com'" => "->and(\$rejected = HashablePassword::verified(\$users, new User, ['email' => 'other@y.com'",
    ], 'lukkAccountCheck("fallback", [$accepted === COMPOSED, $attempts === [DECOMPOSED, COMPOSED], $rejected === null]);');
    $fixture('Feature/PasswordRace', 'fingerprints the password without carrying', [
        '$before = PasswordFingerprint::of($user);' => '$before = PasswordFingerprint::of($user); $contains = str_contains($before, $user->getAuthPassword()); $again = PasswordFingerprint::of($user);',
    ], 'lukkAccountCheck("bindingChanged", [$contains, strlen(hex2bin($before)), $before === $again, PasswordFingerprint::of($user) !== $before]);');
    $fixture('Feature/PasswordRace', 'fingerprints without a TypeError', [], <<<'CODE'
    $fingerprint = PasswordFingerprint::of($user);
    lukkAccountCheck('binding', [strlen(hex2bin($fingerprint)), PasswordFingerprint::matches($fingerprint, $user),
        PasswordFingerprint::matches(str_repeat('0', 64), $user)], $user->getAuthPassword() === null);
CODE);
    $fixture('Feature/PasswordReset', 'points the reset link', [
        'expect(mailActionUrl($notification->toMail($user)))' => <<<'CODE'
$link = mailActionUrl($notification->toMail($user));
    lukkAccountCheck('resetURL', str_replace('the-token', 'PLACEHOLDER', $link), (string) config('lukk.password_reset.frontend_url'));
    expect($link)
CODE,
    ]);
    $fixture('Unit/RegisterRequest', 'keys the identifier on email', [
        'expect((new RegisterRequest)->rules())' => 'expect($rules = (new RegisterRequest)->rules())',
    ], 'lukkAccountCheck("identifierField", [isset($rules["email"]), isset($rules[""])]);');
    $fixture('Unit/RegisterAction', 'names the field the default create is missing', [
        'fn () => registerAction($username)($payload)' => <<<'CODE'
function () use ($username, $payload, $missing) {
        try {
            registerAction($username)($payload);
        } catch (RuntimeException $e) {
            lukkAccountCheck('missingField', str_contains($e->getMessage(), $missing), [$username, $missing]);
            throw $e;
        }
    }
CODE,
    ]);
    foreach ([
        'rejects a registerUsing hook that returns an existing' => 'existing',
        'rejects the default create when the payload lacks' => 'incomplete',
        'rejects a registerUsing hook that does not return' => 'invalid',
    ] as $test => $mode) {
        $fixture('Feature/Registration', $test, [
            'fn () => app(Register::class)' => 'fn () => lukkAccountRefusal("register", fn () => app(Register::class)',
            "]))\n        ->toThrow" => "]), '$mode'))\n        ->toThrow",
        ]);
    }
    $fixture('Unit/RegisterAction', 'accepts a user that is not an Eloquent', [
        'expect(registerAction()' => 'expect($registered = registerAction()',
    ], 'lukkAccountCheck("hostRegistration", (string) $registered->getAuthIdentifier());');
    $fixture('Unit/RegisterAction', 'names the contract a registerUsing hook broke', [
        'fn () => registerAction()' => 'fn () => lukkAccountRefusal("register", fn () => registerAction()',
        "]))\n        ->toThrow" => "]), 'invalid'))\n        ->toThrow",
    ]);
    foreach (['does not write over a recovery reset' => 'changed', 'counts a change refused because' => 'locked',
        'refuses a change for an account deleted' => 'deleted'] as $name => $mode) {
        $fixture('Feature/ChangePassword', $name, [
            'fn () => changeWithInterleaving(' => 'fn () => lukkAccountRefusal("passwordChange", fn () => changeWithInterleaving(',
            $mode === 'locked' ? '))->toThrow(' : "))\n        ->toThrow(" => "), '$mode'))->toThrow(",
        ]);
    }

    $fixture('Feature/AccountDeletion', 'forgets nothing', [
        'expect(app(LockoutRepository::class)->forget' => 'expect($forgotten = app(LockoutRepository::class)->forget',
    ], 'lukkAccountCheck("forgetMissing", $forgotten === 0);');
    $fixture('Feature/AccountDeletion', 'prunes without a passkeys table', [
        "command('lukk:prune')->assertSuccessful();" => "\$exit = command('lukk:prune')->assertSuccessful()->execute();",
    ], 'lukkAccountCheck("pruneMissing", $exit === 0);');
    $fixture('Feature/AccountDeletion', 'skips orphan pruning', [
        'expect(app(PasskeyRepository::class)->pruneOrphaned())' => 'expect($pruned = app(PasskeyRepository::class)->pruneOrphaned())',
    ], 'lukkAccountCheck("pruneOpaque", $pruned);');
    $fixture('Feature/AccountExport', 'exports a numeric identifier', [
        "expect(exporter('phone')" => "expect(\$id = exporter('phone')",
    ], 'lukkAccountCheck("exportPhone", $id, 5551234);');
    $fixture('Feature/AccountExport', 'exports no lockouts for a construction', [
        '->and($export(User::factory()->create())' => '->and($locks = $export(User::factory()->create())',
    ], 'lukkAccountCheck("exportLocks", $locks);');
    $fixture('Feature/AccountExport', 'formats a raw string timestamp', [
        'expect(exporter()(new GenericUser(' => 'expect($empty = exporter()(new GenericUser(',
    ], 'lukkAccountCheck("exportTime", [$export["two_factor"]["confirmed_at"], $empty], "2026-03-04 05:06:07");');
    $fixture('Feature/Passkey', 'prunes on a pre-0.6 schema', [
        'expect(app(PasskeyRepository::class)->pruneOrphaned())' => 'expect($pruned = app(PasskeyRepository::class)->pruneOrphaned())',
    ], <<<'CODE'
    lukkAccountCheck('prune', [$pruned, Passkey::find('live-cred') !== null, Passkey::find('dead-cred') !== null], 'legacy');
CODE);
    $fixture('Feature/Passkey', 'prunes passkeys whose user', [], <<<'CODE'
    lukkAccountCheck('prune', [Passkey::find('cred-living') !== null, Passkey::find('cred-orphan') !== null], 'standalone');
CODE);
    $fixture('Feature/Passkey', 'refuses a credential id that is not a string', [
        "fn () => app(FinishPasskeyLogin::class)(\$ceremony, ['id' => 123])" => <<<'CODE'
function () use ($ceremony) {
        $credential = ['id' => 123];
        try {
            app(FinishPasskeyLogin::class)($ceremony, $credential);
        } catch (ValidationException $e) {
            // Go validates request shape in the public action. PHP delegates
            // that part to its FormRequest before invoking the inner action.
            $rules = (new \Lukk\Http\Requests\PasskeyAssertionRequest)->rules();
            $validator = validator(['ceremony_id' => $ceremony, 'credential' => $credential], $rules);
            lukkAccountCheck('credentialType', [$e->status, $validator->errors()->keys()]);
            throw $e;
        }
    }
CODE,
    ]);
    $fixture('Unit/PasskeyRepository', 'reads the sign count as an integer', [
        'expect((new Passkey)->forceFill' => 'expect($count = (new Passkey)->forceFill',
    ], 'lukkAccountCheck("storedCounter", $count, "7");');
    $fixture('Feature/Passkey', 'refuses a duplicate credential id', [
        'expect(app(PasskeyRepository::class)->existsByCredentialId(' => 'expect($taken = app(PasskeyRepository::class)->existsByCredentialId(',
        '->and(app(PasskeyRepository::class)->existsByCredentialId(' => '->and($free = app(PasskeyRepository::class)->existsByCredentialId(',
    ], 'lukkAccountCheck("duplicateCredential", [$taken, $free]);');
    foreach ([
        'sweeps the default guard' => 'default',
        'names the default guard' => 'null',
        'resolves the default guard' => 'provider',
        'still sweeps the next guard after skipping a non-Eloquent' => 'opaque',
        'still sweeps the next guard after skipping a provider on' => 'remote',
    ] as $test => $mode) {
        $guard = in_array($mode, ['opaque', 'remote'], true) ? 'admin' : 'api';
        $fixture('Isolated/PasskeyPruneMultiGuard', $test, [
            'app(PasskeyRepository::class)->pruneOrphaned()' => '$pruned = app(PasskeyRepository::class)->pruneOrphaned()',
        ], "lukkAccountCheck('guardPrune', [\$pruned, Passkey::find('$guard-live') !== null, Passkey::find('$guard-ghost') !== null], '$mode');");
    }
    $fixture('Unit/PasskeyAssurance', 'lists only the account', [
        'expect(assurance()->credentialIdsFor(' => 'expect($ids = assurance()->credentialIdsFor(',
    ], 'lukkAccountCheck("ownCredentials", $ids);');
    $fixture('Unit/PasskeyAssurance', 'accepts a multi-factor step-up', [
        'expect(assurance()->permitsStepUp(' => 'expect($accepted = assurance()->permitsStepUp(',
    ], 'lukkAccountCheck("verifiedStep", $accepted);');
    $fixture('Unit/PasskeyAssurance', 'hands the client a JSON list', [
        'expect(json_encode(' => 'expect($json = json_encode(',
    ], 'lukkAccountCheck("idsJSON", $json);');
    $fixture('Unit/PasskeyCeremonyConfig', 'builds the ceremony', [], <<<'CODE'
    lukkAccountCheck('rpOptions', [$options['rp'], $options['authenticatorSelection']['userVerification']], config('lukk.passkeys'));
CODE);
    $fixture('Unit/PasskeyCeremonyConfig', 'refuses with its own message', [
        'fn () => ceremony()' => <<<'CODE'
function () {
        try {
            ceremony();
        } catch (InvalidArgumentException $e) {
            lukkAccountCheck('missingRP', str_contains($e->getMessage(), 'rp_id'));
            throw $e;
        }
    }
CODE,
    ]);
})();
