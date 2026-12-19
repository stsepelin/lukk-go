<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Only the copied unit fixtures are changed. All captures use synthetic
// labels or public policy values. Never record a token, credential or key.
(static function () {
    $fixture = static function (string $file, array $replacements): void {
        $path = "tests/{$file}Test.php";
        $source = file_get_contents($path);
        foreach ($replacements as $anchor => $replacement) {
            $source = str_replace($anchor, $replacement, $source, $matches);
            if ($matches === 0) {
                throw new RuntimeException("Unexpected session fixture: {$file}");
            }
        }
        file_put_contents($path, $source);
    };
    $fixture('Unit/AmrClaim', [
        'expect(StartSession::MAX_AMR_METHOD_LENGTH)' => <<<'CODE'
lukkObserve('sessionPolicy', ['amrBounds'], [StartSession::MAX_AMR_METHOD_LENGTH, StartSession::MAX_AMR_LENGTH]);
    expect(StartSession::MAX_AMR_METHOD_LENGTH)
CODE,
    ]);
    $fixture('Unit/Token', [
        'expect((new KeyRing($config))->signingKey())' => <<<'CODE'
$signing = (new KeyRing($config))->signingKey();
    lukkObserve('sessionPolicy', ['missingKey'], $signing['key'] === '');
    expect($signing)
CODE,
    ]);
    $fixture('Unit/ReadsLogoutCredentials', [
        "expect(\$reader->read(\$request))->toBe(['tokens' => [], 'cookie' => false])" => <<<'CODE'
$result = $reader->read($request);
    lukkObserve('sessionPolicy', ['emptyLogout'], [count($result['tokens']), $result['cookie']]);
    expect($result)->toBe(['tokens' => [], 'cookie' => false])
CODE,
    ]);
    $fixture('Unit/CacheDenylist', [
        "expect((new CacheDenylist(['denylist_store' => 'strict']))->hasAny(['family' => '', 'jti' => '']))" => <<<'CODE'
$revoked = (new CacheDenylist(['denylist_store' => 'strict']))->hasAny(['family' => '', 'jti' => '']);
    lukkObserve('sessionPolicy', ['emptyDenylist'], [$revoked, $store->manyCalls]);
    expect($revoked)
CODE,
        "expect((new CacheDenylist(['denylist_store' => 'array']))->has('jti', 'abc'))" => <<<'CODE'
$revoked = (new CacheDenylist(['denylist_store' => 'array']))->has('jti', 'abc');
    lukkObserve('sessionPolicy', ['integerMarker', $store->get('lukk:dl:jti:abc')], $revoked);
    expect($revoked)
CODE,
        "expect((new CacheDenylist(['denylist_store' => 'shared']))->has('jti', 'jti-1'))->toBeTrue()\n        ->and((new CacheDenylist([]))->has('jti', 'jti-1'))" => <<<'CODE'
$shared = (new CacheDenylist(['denylist_store' => 'shared']))->has('jti', 'jti-1');
    $default = (new CacheDenylist([]))->has('jti', 'jti-1');
    lukkObserve('sessionPolicy', ['cacheChoice'], [$shared, $default]);
    expect($shared)->toBeTrue()->and($default)
CODE,
    ]);

    $fixture('Unit/CacheStoreGuard', [
        'CacheStoreGuard::assertCanHoldRevocations(' => 'lukkCheckCache(',
    ]);
    file_put_contents('tests/Unit/CacheStoreGuardTest.php', <<<'CODE'

function lukkCheckCache(Repository $store): void
{
    $accepted = false;
    try {
        CacheStoreGuard::assertCanHoldRevocations($store);
        $accepted = true;
    } finally {
        lukkObserve('sessionPolicy', ['cacheGuard', app()->environment('production'), class_basename($store->getStore())], $accepted);
    }
}
CODE, FILE_APPEND);
    $fixture('Feature/ContractSwap', [
        'expect(fn () => app(Denylist::class))' => 'expect(fn () => lukkObserveDenylistResolution())',
        'expect(app(Denylist::class))->toBeInstanceOf(Denylist::class)' => 'expect(lukkObserveDenylistResolution())->toBeInstanceOf(Denylist::class)',
    ]);
    file_put_contents('tests/Feature/ContractSwapTest.php', <<<'CODE'

function lukkObserveDenylistResolution(): Denylist
{
    $resolved = false;
    try {
        $result = app(Denylist::class);
        $resolved = $result instanceof Denylist;
        return $result;
    } finally {
        lukkObserve('sessionPolicy', ['cacheGuard', app()->environment('production'), 'ArrayStore'], $resolved);
    }
}
CODE, FILE_APPEND);

    // Reconstruct successive lifetime writes on the same family. Only
    // the set of numeric lifetimes and current maximum are portable. Go
    // uses a unique SQL index, PHP uses a cache lock and a separate list.
    file_put_contents('tests/Pest.php', <<<'CODE'

function lukkRecordLifetime(int $ttl, string $guard, ?string $store = null): void
{
    static $histories = null;
    $histories ??= new WeakMap;
    $test = \Pest\TestSuite::getInstance()->test;
    $history = $histories[$test] ?? [];
    $cache = cache()->store($store);
    $index = fn () => array_values(array_map('intval', array_filter($cache->get('lukk:access-ttls:'.$guard, []), 'is_numeric')));
    $before = $index();
    \Lukk\Support\LongestAccessTtl::record($ttl, $guard, $store);
    $now = now()->getTimestamp();
    if (!$history) {
        foreach ($before as $value) {
            $history[] = [$value, $now - $value];
        }
    }
    $history[] = [$ttl, $now];
    $histories[$test] = $history;
    $values = $index();
    sort($values);
    lukkObserve('sessionPolicy', ['lifetime', $guard, $history], [
        \Lukk\Support\LongestAccessTtl::current($guard, $store), $values,
    ]);
}
CODE, FILE_APPEND);
    $fixture('Unit/LongestAccessTtl', ['LongestAccessTtl::record(' => 'lukkRecordLifetime(']);
    $fixture('Unit/DenylistTtl', [
        'LongestAccessTtl::record(' => 'lukkRecordLifetime(',
        "cache()->store()->put('lukk:access-ttl:api:1800', true, 60);" => <<<'CODE'
cache()->store()->put('lukk:access-ttl:api:1800', true, 60);
    lukkObserve('sessionPolicy', ['storedLifetime', cache()->store()->get('lukk:access-ttls:api')[0]], LongestAccessTtl::current('api'));
CODE,
    ]);
    $fixture('Unit/UnclaimedSessionsWindow', [
        '$sessions->mark(\'fam\', 0);' => <<<'CODE'
$sessions->mark('fam', 0);
    $issued = $sessions->issuedAt('fam');
    $now = now()->getTimestamp();
CODE,
        'expect($sessions->issuedAt(\'fam\'))->toBeNull();' => <<<'CODE'
$after = $sessions->issuedAt('fam');
    lukkObserve('sessionPolicy', ['claimRetention', $now, 0], [$issued, $after]);
    expect($after)->toBeNull();
CODE,
        "expect((new UnclaimedSessions(\$store))->issuedAt('fam'))->toBe(1700000000);" => <<<'CODE'
$issued = (new UnclaimedSessions($store))->issuedAt('fam');
    lukkObserve('sessionPolicy', ['claimTime', $store->get('lukk:unclaimed:fam')], $issued);
    expect($issued)->toBe(1700000000);
CODE,
    ]);
    $fixture('Unit/DatabaseRefreshTokenRepository', [
        "\$repo->revokeUserFamiliesExcept(\$user->getKey(), 'sess_42');" => <<<'CODE'
$repo->revokeUserFamiliesExcept($user->getKey(), 'sess_42');
    lukkObserve('sessionPolicy', ['invalidException', 'sess_42'], !str_contains(implode(' ', $queries), '"family_id" !='));
CODE,
        "expect(\$repo->findByHashForUpdate(hash('sha256', 'no-such-token')))->toBeNull()" => <<<'CODE'
$missing = $repo->findByHashForUpdate(hash('sha256', 'no-such-token'));
    lukkObserve('sessionPolicy', ['lookupMiss'], [$missing === null, count($queries)]);
    expect($missing)->toBeNull()
CODE,
        "expect(notNull(\$repo->findByHash(hash('sha256', 't')))->createdAt)->toBeNull()" => <<<'CODE'
$created = notNull($repo->findByHash(hash('sha256', 't')))->createdAt;
    lukkObserve('sessionPolicy', ['missingCreation'], $created === null);
    expect($created)->toBeNull()
CODE,
        "expect(\$revoked)->not->toContain('late')" => <<<'CODE'
$states = DB::table('refresh_tokens')->orderBy('family_id')->pluck('revoked_at', 'family_id')
        ->map(fn ($value) => $value !== null)->all();
    $published = $revoked;
    sort($published);
    lukkObserve('sessionPolicy', ['concurrentLogin', $method], [$published, $states]);
    expect($revoked)->not->toContain('late')
CODE,
        'expect($repo->revokeUserFamilies($user->getKey()))->toBe([]);' => <<<'CODE'
$revoked = $repo->revokeUserFamilies($user->getKey());
    lukkObserve('sessionPolicy', ['noSessions'], [count($queries), count(array_filter($queries, fn ($sql) => str_starts_with($sql, 'update')))]);
    expect($revoked)->toBe([]);
CODE,
    ]);
    $fixture('Unit/PreReadIsolation', [
        'expect($record)->not->toBeNull(' => <<<'CODE'
lukkObserve('sessionPolicy', ['primaryRead', 'ci.deploy'], [$record->scope, DB::connection('lukk_replica_only')->table('refresh_tokens')->count()]);
    expect($record)->not->toBeNull(
CODE,
    ]);
    $fixture('Feature/ModelConnection', [
        'expect($level)->toBe(1);' => <<<'CODE'
lukkObserve('sessionPolicy', ['transaction', 'rotate'], $level);
    expect($level)->toBe(1);
CODE,
        'expect($seen)->toBe(1);' => <<<'CODE'
lukkObserve('sessionPolicy', ['transaction', 'revoke'], $seen);
    expect($seen)->toBe(1);
CODE,
        'expect(max($levels))->toBe(1);' => <<<'CODE'
lukkObserve('sessionPolicy', ['transaction', 'recovery'], max($levels));
    expect(max($levels))->toBe(1);
CODE,
    ]);
    $fixture('Concurrency/RefreshRevokeRace', [
        "expect(\$survived)->toBe(\$engine === 'pgsql');" => <<<'CODE'
lukkObserve('sessionPolicy', ['statementSnapshot', $engine], $survived);
    expect($survived)->toBe($engine === 'pgsql');
CODE,
    ]);
})();
