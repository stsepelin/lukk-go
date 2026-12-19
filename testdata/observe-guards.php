<?php

declare(strict_types=1);

if (realpath('tests') === realpath(__DIR__.'/../../lukk/tests') || !is_file('../names')) {
    throw new RuntimeException('Run the guard observations only on the private testbench.');
}

// Instrument only explicit configuration assertions, never incidental reads
// during boot. Copy just mount, audience, name and lifetime fields. Keys,
// provider settings and credentials must stay inside the testbench.
$file = 'src/Lukk.php';
$source = file_get_contents($file);
$before = 'public static function assertGuardsIsolated(): void';
$wrapper = <<<'PHP'
public static function assertGuardsIsolated(): void
    {
        $ok = false;
        try {
            self::observed_assertGuardsIsolated();
            $ok = true;
        } finally {
            if (str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '', 'Test.php')) {
                \lukkGuardBoot($ok);
            }
        }
    }

    private static function observed_assertGuardsIsolated(): void
PHP;
$source = str_replace($before, $wrapper, $source, $count);
if ($count !== 1) {
    throw new RuntimeException('Missing guard isolation check');
}
$before = <<<'PHP'
public static function actingAs(Authenticatable $user, string $guard = 'api', ?array $abilities = null): void
PHP;
$wrapper = <<<'PHP'
public static function actingAs(Authenticatable $user, string $guard = 'api', ?array $abilities = null): void
    {
        $input = ['guard' => $guard, 'subject' => (string) $user->getAuthIdentifier(),
            'abilities' => $abilities, 'testing' => app()->runningUnitTests()];
        try {
            self::observed_actingAs($user, $guard, $abilities);
        } catch (\RuntimeException $e) {
            \lukkObserve('guardActingAs', $input, null);
            throw $e;
        }
        $token = VerifiedToken::current(\Illuminate\Http\Request::create('/'), $guard);
        \lukkObserve('guardActingAs', $input, [app('auth')->getDefaultDriver(),
            (string) app('auth')->guard($guard)->id(), $token?->claims->sub,
            $token?->claims->scope, $token?->claims->pin]);
    }

    private static function observed_actingAs(Authenticatable $user, string $guard, ?array $abilities): void
PHP;
$source = str_replace($before, $wrapper, $source, $count);
if ($count !== 1) {
    throw new RuntimeException('Missing actingAs helper');
}
file_put_contents($file, $source);

file_put_contents('tests/Pest.php', <<<'PHP'

function lukkPublicGuard(string $name, mixed $config): array
{
    $block = is_array($config) ? $config : [];
    return [
        'name' => $name,
        'audience' => (array) ($block['audience'] ?? []),
        'path' => (string) ($block['path'] ?? ''),
        'domain' => (string) ($block['domain'] ?? ''),
        'wildcard' => array_key_exists('domain', $block) && in_array($block['domain'], [null, ''], true),
        'access' => (int) ($block['access_ttl'] ?? 0),
    ];
}

function lukkGuardBoot(bool $ok): void
{
    $default = \Lukk\Lukk::defaultGuard();
    $auth = config("auth.guards.$default");
    $tokens = $auth['provider'] ?? config('auth.defaults.provider');
    $passwords = config('lukk.user_provider') ?? 'users';
    if (($auth['driver'] ?? null) === 'lukk-jwt' && $tokens !== null && $tokens !== '' && $tokens !== $passwords) {
        // Go binds both sides of one guard to a single provider. The
        // comparable invariant is ownership of a shared account namespace.
        $sources = [];
        foreach ([$tokens, $passwords] as $provider) {
            $entry = config("auth.providers.$provider");
            $driver = $entry['driver'] ?? null;
            if ($driver === 'ldap' && ($entry['model'] ?? null) === 'App\\Ldap\\User' && in_array($entry['rules'] ?? null, [[], ['staff']], true)) {
                $sources[] = ['driver' => 'ldap', 'scope' => $entry['rules'][0] ?? ''];
                continue;
            }
            if (!in_array($driver, ['eloquent', 'database', null], true)) {
                return; // Arbitrary PHP extensions have no typed Go equivalent.
            }
            $sources[] = [
                'driver' => $driver,
                'model' => $entry['model'] ?? null,
                'table' => $entry['table'] ?? null,
                'connection' => $entry['connection'] ?? '',
            ];
        }
        lukkObserve('guardProvider', $sources, $ok);
        return;
    }
    $guards = config('lukk.guards');
    if (!empty($guards) && !is_array($guards)) {
        return; // A truthy scalar cannot be represented by []Config.
    }
    $blocks = [lukkPublicGuard($default, config('lukk'))];
    foreach ($guards ?: [] as $name => $block) {
        if (is_string($name) && $name !== $default && config("auth.guards.$name.driver") !== 'lukk-jwt') {
            return; // No separate driver registration step in Go.
        }
        $blocks[] = lukkPublicGuard((string) $name, $block);
    }
    foreach (\Lukk\Lukk::driverGuardNames() as $name) {
        if ($name !== $default && !isset($guards[$name])) {
            $blocks[] = lukkPublicGuard((string) $name, null);
        }
    }
    lukkObserve('guardIsolation', $blocks, $ok);
}

function lukkObserveGuardRead(string $method, ?string $name, array $result): void
{
    $file = basename(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 2)[1]['file'] ?? '');
    if (!in_array($file, ['LukkHubConfigTest.php', 'MultiGuardConfigTest.php', 'ProviderWiringTest.php'], true)) {
        return;
    }
    $default = \Lukk\Lukk::defaultGuard();
    $guards = config('lukk.guards');
    if ($method === 'guardNames') {
        lukkObserve('guardNames', [$default, is_array($guards) ? array_keys($guards) : []], $result);
        return;
    }
    $name ??= \Lukk\Lukk::currentGuard();
    $parent = lukkPublicGuard($default, config('lukk'));
    $child = $name === $default ? null : lukkPublicGuard($name, $guards[$name] ?? null);
    $resolved = lukkPublicGuard($name, $result);
    lukkObserve('guardPolicy', [$parent, $child], [$name, $resolved['path'], $resolved['domain'], $resolved['access']]);
}
PHP, FILE_APPEND);

foreach (['guardConfig' => '$name', 'guardNames' => 'null'] as $method => $name) {
    $source = file_get_contents($file);
    $signature = '/public static function '.$method.'\([^\n]*\): array\n    \{/';
    $source = preg_replace_callback($signature, static function ($matches) use ($method, $name) {
        $original = str_replace("function $method(", "function observed_$method(", $matches[0]);
        return $matches[0]."\n        \$result = self::observed_{$method}(...func_get_args());\n".
            "        \\lukkObserveGuardRead('$method', $name, \$result);\n        return \$result;\n    }\n\n    ".$original;
    }, $source, -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Expected one Lukk::$method, found $changes");
    }
    file_put_contents($file, $source);
}

// Capture the three real responses from each admin-only policy test,
// leaving its status assertions in place. Record the two unmerged policies.
$file = 'tests/Isolated/PerGuardSecurityConfigTest.php';
$source = file_get_contents($file);
$before = <<<'PHP'
    return $test->postJson('/admin/auth/login', ['email' => $email, 'password' => 'wrong']);
PHP;
$wrapper = <<<'PHP'
    $response = $test->postJson('/admin/auth/login', ['email' => $email, 'password' => 'wrong']);
    static $statuses = [];
    $statuses[] = $response->getStatusCode();
    if (count($statuses) === 3) {
        $limits = static function (string $prefix): array {
            return [
                'enabled' => config("$prefix.features.lockout"),
                'attempts' => config("$prefix.lockout.max_attempts"),
                'login' => config("$prefix.rate_limits.login.max_attempts"),
                'account' => config("$prefix.rate_limits.login.account_max_attempts"),
                'ip' => config("$prefix.rate_limits.login.ip_max_attempts"),
            ];
        };
        lukkObserve('guardSecurity', [$limits('lukk'), $limits('lukk.guards.admin')], $statuses);
        $statuses = [];
    }

    return $response;
PHP;
$source = str_replace($before, $wrapper, $source, $count);
if ($count !== 1) {
    throw new RuntimeException('Missing per-guard login observations');
}
file_put_contents($file, $source);

// Observe lookup results and actual SQL counts for the provider shapes
// supported by both runtimes. Signed or zero host IDs use an explicit Go subject mapping.
$file = 'tests/Feature/GuardTest.php';
$source = file_get_contents($file);
$before = <<<'PHP'
    return (new JwtGuard($verifier, $users))(Request::create('/', server: ['HTTP_AUTHORIZATION' => 'Bearer x']));
PHP;
$wrapper = <<<'PHP'
    $call = fn () => (new JwtGuard($verifier, $users))(Request::create('/', server: ['HTTP_AUTHORIZATION' => 'Bearer x']));
    $test = test()->name();
    $kind = match (true) {
        str_contains($test, 'subject_carrying_a_NUL') => 'opaque',
        str_contains($test, 'every_shape_it_cannot_be_certain_of') => is_int($sub) ? 'integer' : 'opaque',
        str_contains($test, 'integer__key_type') => 'integer',
        str_contains($test, 'failing_lookup') => 'error',
        default => null,
    };
    if ($kind === null) {
        return $call();
    }
    try {
        [$found, $lookups] = lookupsDuring($call);
        lukkObserve('guardSubject', [$kind, (string) $sub], [$found !== null, $lookups]);
        return $found;
    } catch (QueryException $e) {
        lukkObserve('guardSubject', [$kind, (string) $sub], 'provider-error');
        throw $e;
    }
PHP;
$source = str_replace($before, $wrapper, $source, $count);
if ($count !== 1) {
    throw new RuntimeException('Missing provider lookup fixture');
}
file_put_contents($file, $source);

$file = 'tests/Feature/LockoutTest.php';
$source = file_get_contents($file);
$source = preg_replace_callback('/command\(\x27lukk:release\x27, \[\x27subject\x27 => (\x27x@y.com\x27|\$ulid), \x27--purpose\x27 => (\x27nonsense\x27|\x27two_factor\x27)\]\)->assert(?:Failed|Successful)\(\);/',
    static fn ($m) => "lukkObserve('guardLockout', ['release', {$m[1]}, {$m[2]}], ".substr($m[0], 0, -1)."->execute() === 0);",
    $source, -1, $changes);
if ($changes !== 2) {
    throw new RuntimeException('Missing operator release fixtures');
}
$source = str_replace("Schema::drop('lukk_lockouts');\n\n    command('lukk:prune')->assertSuccessful();",
    "Schema::drop('lukk_lockouts');\n\n    lukkObserve('guardLockout', ['prune'], command('lukk:prune')->assertSuccessful()->execute() === 0);", $source);

$source = preg_replace_callback('/app\(LockoutRepository::class\)->recordFailure\(\x27login\x27, \x27idn:(raced|released|whole|first)@y.com\x27, ([^)]*)\)/',
    static fn ($m) => "lukkObservedFailure('{$m[1]}', {$m[2]})", $source, -1, $changes);
if ($changes !== 4) {
    throw new RuntimeException('Missing first-counter race fixtures');
}
// Capture the winner's actual count independently of the final result.
$source = str_replace("'guard' => 'api', 'attempts' => 4, 'created_at' => now(),", "'guard' => 'api', 'attempts' => (\$GLOBALS['lukk_race_attempts'] = 4), 'created_at' => now(),", $source);
$source = str_replace('$lockouts->summariesForSubjects(', 'lukkObservedSummaries($lockouts, ', $source, $changes);
if ($changes !== 3) {
    throw new RuntimeException('Missing lockout summary fixtures');
}
$source .= <<<'PHP'

function lukkObservedSummaries(LockoutRepository $store, array $names, string $guard): array
{
    $result = $store->summariesForSubjects($names, $guard);
    lukkObserve('guardLockout', ['summaries', $names, Schema::hasTable('lukk_lockouts')], count($result));

    return $result;
}

function lukkObservedFailure(string $fixture, ?string $guard): int
{
    $subject = "idn:$fixture@y.com";
    $attempts = app(LockoutRepository::class)->recordFailure('login', $subject, $guard);
    $row = Lockout::where('subject', $subject)->firstOrFail();
    $prior = $fixture === 'raced' ? $GLOBALS['lukk_race_attempts'] : 0;
    lukkObserve('guardLockout', ['failure', $fixture, (string) $guard, $prior, config('lukk.lockout.max_attempts')],
        [$attempts, (int) $row->attempts, (string) $row->guard === (string) $guard, $row->created_at !== null]);

    return $attempts;
}
PHP;
file_put_contents($file, $source);
