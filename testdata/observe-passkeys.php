<?php

declare(strict_types=1);

// The driver has already copied Pest and its fixtures into a private tree.
// Never export a serialized credential, ciphertext or challenge.
if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

(function (): void {
    $file = 'tests/Unit/PasskeyRepositoryTest.php';
    $source = file_get_contents($file);
    $replace = static function (string $anchor, string $replacement) use (&$source): void {
        $source = str_replace($anchor, $replacement, $source, $matches);
        if ($matches !== 1) {
            throw new RuntimeException("Expected one passkey anchor: $anchor");
        }
    };
    $after = static function (string $label, string $probe) use (&$source): void {
        $start = strpos($source, "it('$label");
        if ($start === false || ($end = strpos($source, "\n});", $start)) === false) {
            throw new RuntimeException("Missing passkey case: $label");
        }
        $source = substr_replace($source, "\n    ".$probe, $end, 0);
    };

    $after('stores and finds', <<<'CODE'
lukkObserve('pkRecord', 'store', [
        $record->credentialId, (int) $record->userId, $record->publicKey === 'COSE-PUBLIC-KEY',
        $record->transports, $record->aaguid, $record->name,
        Passkey::findOrFail('cred-1')->public_key !== 'COSE-PUBLIC-KEY',
    ]);
CODE);
    $after('returns null for an unknown', <<<'CODE'
lukkObserve('pkRecord', 'unknown', passkeys()->findByCredentialId('nope') !== null);
CODE);
    $after('lists a user', <<<'CODE'
$ids = passkeys()->credentialIdsFor(7);
    sort($ids);
    $rows = passkeys()->summariesForUser(7);
    $fields = array_keys($rows[0]);
    sort($fields);
    lukkObserve('pkProjection', 'list', [$ids, count($rows), $fields]);
CODE);
    $after('summarises each credential', <<<'CODE'
$rows = passkeys()->summariesForUser(7);
    foreach (['created_at', 'last_used_at'] as $date) {
        $rows[0][$date] = gmdate('c', $rows[0][$date]);
    }
    lukkObserve('pkProjection', now()->getTimestamp(), $rows);
CODE);
    $after('updates the sign count', <<<'CODE'
lukkObserve('pkCounter', [5, [9]], passkeys()->findByCredentialId('a')->signCount);
CODE);
    $replace("expect(notNull(passkeys()->findByCredentialId('a'))->lastUsedAt)->toBeNull();",
        "expect(\$before = notNull(passkeys()->findByCredentialId('a'))->lastUsedAt)->toBeNull();");
    $after('stamps the last use', <<<'CODE'
lukkObserve('pkCounter', [5, [6], now()->getTimestamp()], [$before, passkeys()->findByCredentialId('a')->lastUsedAt]);
CODE);
    $replace('expect(passkeys()->pruneOrphaned())->toBe(0);', <<<'CODE'
expect($pruned = passkeys()->pruneOrphaned())->toBe(0);
    lukkObserve('pkPrune', 'missing', $pruned);
CODE);
    $replace('expect(passkeys()->pruneOrphaned())->toBe(1)', 'expect($pruned = passkeys()->pruneOrphaned())->toBe(1)');
    $after('judges orphans', <<<'CODE'
lukkObserve('pkPrune', 'single', [$pruned, Passkey::find('admin-cred') !== null]);
CODE);
    $replace("fn () => passkeys()->store(9, new NewPasskey('dup', 'k', 0))", <<<'CODE'
function () {
        try {
            passkeys()->store(9, new NewPasskey('dup', 'k', 0));
        } catch (QueryException $e) {
            lukkObserve('pkDuplicate', 'dup', $e instanceof \Illuminate\Database\UniqueConstraintViolationException);
            throw $e;
        }
    }
CODE);
    $replace("expect(passkeys()->delete(9, 'mine'))", "expect(\$foreign = passkeys()->delete(9, 'mine'))");
    $replace("expect(passkeys()->findByCredentialId('mine'))->not", "expect(\$kept = passkeys()->findByCredentialId('mine'))->not");
    $replace("expect(passkeys()->delete(7, 'mine'))", "expect(\$own = passkeys()->delete(7, 'mine'))");
    $after('deletes only the owner', <<<'CODE'
lukkObserve('pkDelete', 'owner', [$foreign, $kept !== null, $own, passkeys()->findByCredentialId('mine') !== null]);
CODE);
    $after('reads an undecryptable', <<<'CODE'
lukkObserve('pkRecord', 'unreadable', passkeys()->findByCredentialId('cred-rotated-key') !== null);
CODE);
    $after('keeps the COSE', <<<'CODE'
lukkObserve('pkProjection', 'hidden', [
        array_key_exists('public_key', $serialized), array_key_exists('aaguid', $serialized), $serialized['credential_id'],
    ]);
CODE);
    $after('never moves a sign count', <<<'CODE'
lukkObserve('pkCounter', [4, [6, 5]], $repo->findByCredentialId('cred-race')->signCount);
CODE);
    $after('still stamps last use', <<<'CODE'
lukkObserve('pkCounter', [0, [0], now()->getTimestamp()], $repo->summariesForUser(1)[0]['last_used_at']);
CODE);
    $replace('->and($repo->deleteForUser(1))->toBe(0);', '->and($removed = $repo->deleteForUser(1))->toBe(0);');
    $after('reads and erases nothing', <<<'CODE'
lukkObserve('pkDelete', 'missing', [count($repo->summariesForUser(1)), $removed === 0]);
CODE);
    $after('summarises a row', <<<'CODE'
lukkObserve('pkProjection', 'raw', array_intersect_key(passkeys()->summariesForUser(7)[0], array_flip(['credential_id', 'created_at', 'last_used_at'])));
CODE);
    file_put_contents($file, $source);

    $file = 'tests/Isolated/AccountDeletionMultiGuardTest.php';
    $source = file_get_contents($file);
    $after('never prunes a passkey', <<<'CODE'
lukkObserve('pkPrune', 'guard', [Passkey::find('admin-cred') !== null, Passkey::find('ghost-cred') !== null]);
CODE);
    $after('skips a guard whose provider is non-Eloquent', <<<'CODE'
lukkObserve('pkPrune', 'opaque', Passkey::count());
CODE);
    foreach (['user', 'admin'] as $name) {
        $call = 'app(PasskeyChallengeStore::class)->pullForUser($'.$name.'->getKey())';
        $replace($call, '$'.$name.'Challenge = '.$call);
    }
    $after('never lets one guard\\\'s in-flight', <<<'CODE'
lukkObserve('pkChallenges', null, [$userChallenge === 'USER-CHALLENGE', $adminChallenge === 'ADMIN-CHALLENGE']);
CODE);
    foreach ([
        'skips a guard whose provider lives' => ['remote', 'admin-cred'],
        'leaves a row it cannot attribute' => ['legacy', 'legacy-cred'],
        'sweeps nothing at all' => ['precolumn', 'admin-cred'],
    ] as $label => [$kind, $id]) {
        $start = strpos($source, "it('$label");
        $call = 'app(PasskeyRepository::class)->pruneOrphaned()';
        $at = strpos($source, $call, $start);
        if ($at === false || $at > strpos($source, "\n});", $start)) {
            throw new RuntimeException("Missing orphan cleanup: $kind");
        }
        $source = substr_replace($source, '$pruned = ', $at, 0);
        $after($label, "lukkObserve('pkPrune', '$kind', [\$pruned, Passkey::find('$id') !== null]);");
    }
    file_put_contents($file, $source);

    $file = 'tests/Unit/WebAuthnCeremonyTest.php';
    $source = file_get_contents($file);
    $needle = 'fn () => new SpomkyWebAuthnCeremony([';
    $source = str_replace($needle, 'fn () => observedCeremonyConfig([', $source, $matches);
    if ($matches !== 2) {
        throw new RuntimeException('Unexpected ceremony configuration cases');
    }
    $source .= <<<'CODE'

function observedCeremonyConfig(array $config): SpomkyWebAuthnCeremony
{
    try {
        return new SpomkyWebAuthnCeremony($config);
    } catch (InvalidArgumentException $e) {
        lukkObserve('pkCeremony', ['config', $config['rp_id'], $config['origins']], $e instanceof InvalidArgumentException);
        throw $e;
    }
}
CODE;
    $replace('    spomkyRefusal(fn () => spomky()->verifyAssertion($assertion, $challenge, $stored));',
        '    $refusal = spomkyRefusal(fn () => spomky()->verifyAssertion($assertion, $challenge, $stored));');
    $replace('expect(spomky()->verifyAssertion($assertion, $challenge, $stored)->signCount)->toBeInt();', <<<'CODE'
expect($counter = spomky()->verifyAssertion($assertion, $challenge, $stored)->signCount)->toBeInt();
    lukkObserve('pkCeremony', ['origin', $origin], [$refusal instanceof PasskeyVerificationFailed, is_int($counter)]);
CODE);
    $replace('expect(spomky()->verifyAssertion($assertion, $challenge, $ahead)->signCount)->toBeLessThan(1000);', <<<'CODE'
expect($counter = spomky()->verifyAssertion($assertion, $challenge, $ahead)->signCount)->toBeLessThan(1000);
    lukkObserve('pkCeremony', ['regression', $ahead->signCount, $counter], $counter < $ahead->signCount);
CODE);
    foreach ([
        'spomkyRefusal(fn () => spomky()->verifyRegistration(1, $assertion, $challenge))' => 'wrongRegistration',
        'spomkyRefusal(fn () => spomky()->verifyAssertion($attestation, $regChallenge, $stored))' => 'wrongLogin',
    ] as $call => $name) {
        $replace($call, '($'.$name.' = '.$call.')');
    }
    $after('names a response', <<<'CODE'
lukkObserve('pkCeremony', ['wrongType'], [$wrongRegistration instanceof PasskeyVerificationFailed, $wrongLogin instanceof PasskeyVerificationFailed]);
CODE);
    $after('advertises ES256', <<<'CODE'
lukkObserve('pkCeremony', ['exclude', ['BAUG', 'BwgJ']], [array_column($options['pubKeyCredParams'], 'alg'), $options['excludeCredentials']]);
CODE);
    $after('asks for the configured', <<<'CODE'
lukkObserve('pkCeremony', ['allow', ['BAUG']], [$options['userVerification'], $options['allowCredentials']]);
CODE);
    file_put_contents($file, $source);

    $file = 'tests/Feature/PasskeyIntegrationTest.php';
    $source = file_get_contents($file);
    $after('rejects responses presented', <<<'CODE'
$refused = static function (Closure $verify): bool {
        try {
            $verify();
            return false;
        } catch (PasskeyVerificationFailed) {
            return true;
        }
    };
    lukkObserve('pkCeremony', ['mismatch'], [
        $refused(fn () => $ceremony->verifyRegistration(1, $assertion, $loginChallenge)),
        $refused(fn () => $ceremony->verifyAssertion($attestation, $regChallenge, $stored)),
        $refused(fn () => $ceremony->verifyRegistration(1, $attestation, $loginChallenge)),
        $refused(fn () => $ceremony->verifyAssertion($assertion, $regChallenge, $stored)),
    ]);
CODE);
    $after('reads an unreadable stored', <<<'CODE'
lukkObserve('pkCeremony', ['unreadable'], app(WebAuthnCeremony::class)->isMultiFactor($record));
CODE);
    $replace("expect(\$ceremony->authenticationOptions(str_repeat('A', 43), [])['timeout'] ?? null)->toBe(\$sent);", <<<'CODE'
expect($actual = $ceremony->authenticationOptions(str_repeat('A', 43), [])['timeout'] ?? null)->toBe($sent);
    lukkObserve('pkCeremony', ['timeout', $timeout], $actual);
CODE);
    file_put_contents($file, $source);
})();
