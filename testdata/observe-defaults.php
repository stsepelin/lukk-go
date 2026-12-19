<?php

declare(strict_types=1);

if (realpath('tests') === realpath(__DIR__.'/../../lukk/tests') || !function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Only public configuration inputs reach the trace. In particular do not
// serialize the package or guard blocks, provider objects, OTPs or URLs.
file_put_contents('tests/Pest.php', <<<'CODE'

function lukkDefaults(string $operation, mixed $config, mixed $result): void
{
    lukkObserve('defaults', [$operation, $config], $result);
}

function lukkObservedMounts(): void
{
    $blocks = [];
    $names = [config('lukk.guard') ?: 'api' => config('lukk')];
    $flags = ['two_factor', 'logout_all', 'change_password', 'account_deletion',
        'registration', 'passkeys', 'email_verification', 'password_reset'];
    foreach ($names + (array) config('lukk.guards') as $name => $block) {
        $blocks[] = ['name' => $name, 'domain' => $block['domain'] ?? '', 'path' => $block['path'] ?? '',
            'routes' => $block['routes'] ?? true,
            'features' => (object) array_intersect_key($block['features'] ?? [], array_flip($flags))];
    }
    $routes = [];
    foreach (lukkRoutes() as $route) {
        foreach (array_diff($route->methods(), ['HEAD']) as $method) {
            $routes[] = [$method, '/'.$route->uri(), $route->getDomain() ?? ''];
        }
    }
    sort($routes);
    lukkDefaults('routes', $blocks, $routes);
}

function lukkObservedLockout($repo, ?int $wait = null, bool $checkWait = false): void
{
    $block = config('lukk.lockout');
    lukkDefaults('lockout', [$block['max_attempts'] ?? null, $block['release_after'] ?? null, $checkWait],
        [$repo->maxAttempts(), $wait]);
}

function lukkObservedRP(Closure $make): mixed
{
    $block = config('lukk.passkeys');
    try {
        return $make();
    } catch (InvalidArgumentException $exception) {
        lukkDefaults('invalidRP', [$block['rp_id'] ?? '', $block['origins'] ?? []], false);
        throw $exception;
    }
}
CODE, FILE_APPEND);

// Check each distinct route setup once per relevant dataset. The PHP
// middleware assertions remain in place, independent of the route set.
foreach (['CustomPath', 'DegradedIdentity', 'LogoutAllDisabled', 'RegisterDisabled', 'RouteManifest',
    'RoutesOff', 'TwoFactorPerGuard', 'TwoFactorUnset', 'MultiGuard', 'MultiGuardAbilities'] as $suite) {
    file_put_contents("tests/Isolated/{$suite}Test.php", <<<'CODE'

afterEach(function () {
    $method = $this->name();
    if (preg_match('/_it_(?:mounts_every_route|still_mounts_the_routes|reads_logout__all_per_guard|leaves_the_calling_session_routes|does_not_expose_the__auth_register|mounts_exactly_these_routes|names_only_rate_limiters|mounts_no_route|mounts_the_challenge_redemption|does_not_mount_two_factor_management|attaches_the_extra_guard_s_own_throttle|structurally_requires_the_gate)/', $method)) {
        lukkObservedMounts();
    }
});
CODE, FILE_APPEND);
}
file_put_contents('tests/Unit/ExtraGuardRoutesTest.php', "\nafterEach(fn () => lukkObservedMounts());\n", FILE_APPEND);

(function (): void {
    $file = 'tests/Feature/ScheduleTest.php';
    $source = str_replace('    return collect(app(Schedule::class)->events())', <<<'CODE'
    $expressions = [];
    foreach (app(Schedule::class)->events() as $event) {
        if (str_contains((string) $event->command, 'lukk:prune')) {
            $expressions[] = $event->expression;
        }
    }
    lukkDefaults('schedule', Lukk::$runsScheduledPruning, $expressions);
    return collect(app(Schedule::class)->events())
CODE, file_get_contents($file));
    file_put_contents($file, $source);

    $file = 'tests/Unit/LockoutConfigTest.php';
    $source = str_replace('    return [$repo->maxAttempts(),', <<<'CODE'
    lukkObservedLockout($repo, $repo->availableIn('login', 'subject-'.md5(serialize($lockout)), null), true);
    return [$repo->maxAttempts(),
CODE, file_get_contents($file));
    $source = str_replace('    expect(app(LockoutRepository::class)->maxAttempts())', <<<'CODE'
    lukkObservedLockout(app(LockoutRepository::class));
    expect(app(LockoutRepository::class)->maxAttempts())
CODE, $source);
    file_put_contents($file, $source);

    $file = 'tests/Feature/ConfigDegradationTest.php';
    $source = str_replace('    $check(app(LockoutRepository::class));', <<<'CODE'
    $repo = app(LockoutRepository::class);
    $check($repo);
    $timer = $key === 'lockout.release_after';
    lukkObservedLockout($repo, $timer ? $repo->availableIn('login', 'id:1', 'api') : null, $timer);
CODE, file_get_contents($file));
    $source = str_replace('expect(fn () => app(WebAuthnCeremony::class))->toThrow',
        'expect(fn () => lukkObservedRP(fn () => app(WebAuthnCeremony::class)))->toThrow', $source);
    file_put_contents($file, $source);

    $file = 'tests/Unit/PasskeyCeremonyConfigTest.php';
    $source = str_replace('expect(fn () => ceremony())->toThrow', 'expect(fn () => lukkObservedRP(fn () => ceremony()))->toThrow', file_get_contents($file));
    $source = str_replace("    expect(\$options['rp'])", <<<'CODE'
    $rp = config('lukk.passkeys');
    lukkDefaults('rp', [$rp['rp_id'], $rp['rp_name'], $rp['origins'], $rp['user_verification']],
        [$options['rp']['id'], $options['rp']['name'], $options['authenticatorSelection']['userVerification']]);
    expect($options['rp'])
CODE, $source);
    file_put_contents($file, $source);

    $file = 'tests/Unit/ProviderDefaultsTest.php';
    $source = str_replace('    $limiter = app(LoginRateLimiter::class);', <<<'CODE'
    $limiter = app(LoginRateLimiter::class);
    $login = config('lukk.rate_limits.login');
    lukkDefaults('login', [$login['max_attempts'] ?? null, $login['decay_seconds'] ?? null, $login['account_max_attempts'] ?? null],
        [wired($limiter, 'maxAttempts'), wired($limiter, 'decaySeconds'), wired($limiter, 'accountMaxAttempts')]);
CODE, file_get_contents($file));
    $source = str_replace('    $verify = app(VerifyTwoFactorChallenge::class);', <<<'CODE'
    $verify = app(VerifyTwoFactorChallenge::class);
    $challenge = config('lukk.rate_limits.two_factor');
    lukkDefaults('challenge', [$challenge['max_attempts'] ?? null, $challenge['decay_seconds'] ?? null],
        [wired($verify, 'maxAttempts'), wired($verify, 'decaySeconds')]);
CODE, $source);
    $source = str_replace('    expect(wired(app(EnableTwoFactor::class)', <<<'CODE'
    lukkDefaults('recovery', config('lukk.two_factor.recovery_codes'),
        [wired(app(EnableTwoFactor::class), 'recoveryCodes'), wired(app(RegenerateRecoveryCodes::class), 'recoveryCodes')]);
    expect(wired(app(EnableTwoFactor::class)
CODE, $source);
    $source = str_replace('    expect($store->pullForCeremony($early))', '    expect($alive = $store->pullForCeremony($early))', $source);
    $source = str_replace('    expect($store->pullForCeremony($late))->toBeNull();', <<<'CODE'
    expect($expired = $store->pullForCeremony($late))->toBeNull();
    lukkDefaults('passkeyTTL', [$configured, $kept], [$alive === 'EARLY', $expired === null]);
CODE, $source);
    $source = str_replace("    expect((int) \$query['expires'])", <<<'CODE'
    lukkDefaults('verifyTTL', $configured, (int) $query['expires'] - now()->getTimestamp());
    expect((int) $query['expires'])
CODE, $source);
    $source = str_replace('fn () => (new LukkServiceProvider(app()))->boot()', <<<'CODE'
function () {
        $ok = false;
        try {
            (new LukkServiceProvider(app()))->boot();
            $ok = true;
        } finally {
            lukkGuardBoot($ok);
        }
    }
CODE, $source);
    $source = str_replace('        return $notification::$createUrlCallback;', <<<'CODE'
        lukkDefaults('notification', [$feature, $flag], $notification::$createUrlCallback !== null);
        return $notification::$createUrlCallback;
CODE, $source);
    file_put_contents($file, $source);
})();

(function (): void {
    $file = 'tests/Unit/ProviderWiringTest.php';
    $source = str_replace('    return app($abstract);', <<<'CODE'
    try {
        $service = app($abstract);
    } catch (RuntimeException $exception) {
        if ($abstract === UnclaimedSessions::class && config('lukk.denylist_store') === 'array') {
            lukkDefaults('memoryStore', null, false);
        }
        throw $exception;
    }
    if ($abstract === TwoFactorProvider::class) {
        $block = config('lukk.two_factor');
        $settings = (fn () => $this->config)->call($service);
        lukkDefaults('otp', [$block['window'] ?? null, $block['issuer'] ?? null, config('app.name')],
            [$settings['window'], $settings['issuer']]);
    }
    return $service;
CODE, file_get_contents($file));
    $source = str_replace('    expect(app(LockoutRepository::class)->maxAttempts())', <<<'CODE'
    lukkObservedLockout(app(LockoutRepository::class));
    expect(app(LockoutRepository::class)->maxAttempts())
CODE, $source);
    $source = str_replace('        return $users;', <<<'CODE'
        lukkDefaults('provider', [$guard, config('lukk.guard'), config('lukk.user_provider'), config("auth.guards.$guard.provider")],
            $users->getModel() === Admin::class);
        return $users;
CODE, $source);
    file_put_contents($file, $source);

    $file = 'tests/Unit/HubTest.php';
    $source = str_replace("    expect(app(Denylist::class)->hasAny(['jti' => '', 'fid' => '']))", <<<'CODE'
    lukkDefaults('emptyDenylist', null, app(Denylist::class)->hasAny(['jti' => '', 'fid' => '']));
    expect(app(Denylist::class)->hasAny(['jti' => '', 'fid' => '']))
CODE, file_get_contents($file));
    $source = str_replace('    expect(Lukk::refreshTokenModel())->toBe(RefreshToken::class);',
        '    expect($default = Lukk::refreshTokenModel())->toBe(RefreshToken::class);', $source);
    $source = str_replace('    expect($user->refreshTokens()->count())->toBe(2);',
        '    expect($before = $user->refreshTokens()->count())->toBe(2);', $source);
    $source = str_replace("    expect(\$user->refreshTokens()->whereNull('revoked_at')->count())->toBe(0);", <<<'CODE'
    expect($after = $user->refreshTokens()->whereNull('revoked_at')->count())->toBe(0);
    lukkDefaults('revokeSessions', null, [$before, $after]);
CODE, $source);
    $source = str_replace('    expect(Lukk::refreshTokenModel())->toBe(MyRefreshToken::class);', <<<'CODE'
    expect(Lukk::refreshTokenModel())->toBe(MyRefreshToken::class);
    lukkDefaults('tokenStore', null, [$default === RefreshToken::class, Lukk::refreshTokenModel() === MyRefreshToken::class]);
CODE, $source);
    file_put_contents($file, $source);

    $file = 'tests/Unit/ConfigMergeTest.php';
    $source = str_replace('    $merged = LukkServiceProvider::mergeConfig($defaults, $published);', <<<'CODE'
    $merged = LukkServiceProvider::mergeConfig($defaults, $published);
    lukkDefaults('merge', [$published['rate_limits']['login']['max_attempts'], $published['rate_limits']['login']['decay_seconds'],
        $published['two_factor']['window'], $published['passkeys']['challenge_ttl'], $published['features']['two_factor'],
        $published['audience'], $published['passkeys']['origins'], $defaults['passkeys']['user_verification']],
        [$merged['rate_limits']['login']['max_attempts'], $merged['rate_limits']['login']['decay_seconds'],
        $merged['rate_limits']['login']['ip_max_attempts'], $merged['two_factor']['window'], $merged['two_factor']['recovery_codes'],
        $merged['two_factor']['challenge_ttl'], $merged['passkeys']['challenge_ttl'], $merged['features']['two_factor'],
        $merged['audience'], $merged['passkeys']['origins'], $merged['passkeys']['user_verification'], $merged['algorithm']]);
CODE, file_get_contents($file));
    $source = str_replace("    expect(\$defaults['features'])", <<<'CODE'
    lukkDefaults('sessionDefaults', null, $defaults['features']['logout_all']);
    expect($defaults['features'])
CODE, $source);
    file_put_contents($file, $source);
})();
