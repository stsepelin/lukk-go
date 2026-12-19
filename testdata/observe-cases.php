<?php

declare(strict_types=1);

// Called only on the private testbench created by compare-cases.sh. Keep
// running the real methods and all original Pest assertions. Capture only
// named, non-secret arguments. Never dump a config, request or token.
if (realpath('tests') === realpath(__DIR__.'/../../lukk/tests') || !is_file('../names')) {
    throw new RuntimeException('Run scripts/compare-cases.sh from the Go module.');
}

$observer = <<<'PHP'

function lukkObserve(string $operation, mixed $input, mixed $result): void
{
    $case = \Pest\TestSuite::getInstance()->test;
    if ($case === null || ($operation === 'hasUsablePassword' && $input === null)) {
        return;
    }
    if ($operation === 'resolve' && $case::class !== 'P\Tests\Feature\RepeatedHourTest') {
        return;
    }
    // Do not count ordinary application boot as testing guard defaults.
    if (in_array($operation, ['defaultGuard', 'usernameField', 'usesAbilities', 'enforcesTwoFactor'], true)
        && !str_ends_with(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 2)[1]['file'] ?? '', 'Test.php')) {
        return;
    }
    $id = $case::class.'::'.$case->name();
    if ($case->usesDataProvider()) {
        $id .= '"'.$case->dataName().'"';
    }
    $line = json_encode([$id, $operation, $input, $result], JSON_THROW_ON_ERROR);
    file_put_contents(__DIR__.'/../../cases.jsonl', $line."\n", FILE_APPEND | LOCK_EX);
}
PHP;
$pest = file_get_contents('tests/Pest.php');
$pest = str_replace('function failedRulesFor(array $rules,', 'function failedRulesFor(string $form, array $rules,', $pest);
$pest = str_replace('    return $validator->failed()[$field] ?? [];', <<<'PHP'
    $identifier = config('lukk.username') ?: 'email';
    $exists = false;
    $bytes = null;
    $value = $data[$identifier] ?? null;
    if (is_string($value) && preg_match('//u', $value) !== 1) {
        // JSON cannot represent an invalid byte sequence. Keep it out of
        // the observer's own uniqueness lookup too.
        $bytes = base64_encode($value);
        unset($data[$identifier]);
    } elseif ($form === 'Register' && is_string($value)) {
        $provider = config('lukk.user_provider') ?? 'users';
        $model = config("auth.providers.$provider.model");
        $exists = $model::query()->where($identifier, $value)->exists();
    }
    lukkObserve('validate', [$form, $field, (object) $data, $identifier, $exists, $bytes], $validator->errors()->get($field));
    return $validator->failed()[$field] ?? [];
PHP, $pest);
file_put_contents('tests/Pest.php', $pest."\n".$observer."\n");
foreach (['Unit/FormRequestRules', 'Unit/RegisterRequest', 'Unit/ResetPasswordRequest', 'Feature/Login', 'Isolated/Username'] as $name) {
    $file = "tests/{$name}Test.php";
    $body = preg_replace('/failedRulesFor\(\(new (\w+)Request\)/', "failedRulesFor('$1', (new $1Request)", file_get_contents($file), -1, $changes);
    if (!$changes) {
        throw new RuntimeException("No rule observations for $name");
    }
    file_put_contents($file, $body);
}

// Wrap a single public or private method without altering its implementation.
// The observation expressions below are an explicit allowlist, including
// the precise fields to retain on both sides of each call.
function observe(string $class, string $method, string $input, string $output = '$result'): void
{
    $file = "src/$class.php";
    $signature = '/(public|private) (static )?function '.$method.'\([^\n]*\): [^\n]+\n    \{/';
    $wrapped = preg_replace_callback($signature, static function ($matches) use ($method, $input, $output) {
        $call = !empty($matches[2]) ? 'self::' : '$this->';
        $original = str_replace("function $method(", "function observed_$method(", $matches[0]);

        $invoke = "\$result = {$call}observed_{$method}(...func_get_args());";
        if ($method === 'usernameField') {
            $invoke = "try { $invoke } catch (\\InvalidArgumentException \$e) { \\lukkObserve('$method', $input, null); throw \$e; }";
        }
        return $matches[0]."\n        $invoke\n".
            "        \\lukkObserve('$method', $input, $output);\n        return \$result;\n    }\n\n    ".$original;
    }, file_get_contents($file), -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Expected one $class::$method, found $changes");
    }
    file_put_contents($file, $wrapped);
}

observe('Support/Abilities', 'fromScope', '$scope', '$result->all()');
observe('Support/Abilities', 'can', '[$this->granted, $ability]');
observe('Support/Abilities', 'canAny', '[$this->granted, $abilities]');
observe('Support/Abilities', 'canAll', '[$this->granted, $abilities]');
observe('Support/Abilities', 'toScope', '$this->granted');
observe('Actions/StartSession', 'encodeAmr', '$amr');
observe('Actions/StartSession', 'decodeAmr', '$stored');
observe('Support/SessionAuthentication', 'decode', '$stored', '[$result->methods, $result->authTime]');
observe('Support/SessionAuthentication', 'encode', '[$this->methods, $this->authTime]');
observe('Support/UnclaimedSessions', 'window', '(object) array_intersect_key($config, array_flip(["claim_seconds", "access_ttl", "leeway"]))');
observe('Lukk', 'leeway', '$config["leeway"] ?? null');
observe('Lukk', 'normalizeIp', '[$ip, config("lukk.rate_limits.ipv6_prefix")]');
observe('Auth/LoginRateLimiter', 'normalize', 'base64_encode($identifier)', 'base64_encode($result)');
observe('Support/AccessTtl', 'seconds', '$config["access_ttl"] ?? null');
observe('Support/RefreshCookie', 'name', '[Lukk::guardConfig()["cookie"]["refresh_name"] ?? null, self::secure(), Lukk::currentGuard(), Lukk::defaultGuard()]');
observe('Support/RefreshCookie', 'secure', 'Lukk::guardConfig()["cookie"]["secure"] ?? null');
observe('Support/RefreshCookie', 'ttlMinutes', 'Lukk::guardConfig()["refresh_ttl"] ?? null');
observe('Support/RefreshCookie', 'expiresAt', '[$familyExpiresAt, now()->getTimestamp()]');
observe('Lukk', 'usernameField', 'config("lukk.username")');
observe('Lukk', 'defaultGuard', 'config("lukk.guard")');
observe('Lukk', 'usesAbilities', '[self::guardConfig($guard)["features"]["abilities"] ?? false, self::$abilitiesUsing !== null]');
observe('Lukk', 'enforcesTwoFactor', 'self::guardConfig($guard)["features"]["two_factor"] ?? null');
observe('Support/AuthenticationMethods', 'password', 'null');
observe('Support/AuthenticationMethods', 'passkey', '$multiFactor');
observe('Support/AuthenticationMethods', 'withOneTimePassword', '$firstFactor');
observe('Support/RepeatedHour', 'resolve', '["zone" => $read->getTimezone()->getName(), "read" => $read->getTimestamp(), "now" => $now]');
observe('Support/RecoveryCode', 'setSize', '$configured');

// Record the actual projections checked by the multi-guard tests. Each
// anchor must occur exactly once. Keep the original Pest assertions intact.
$file = 'tests/Isolated/AccountDeletionMultiGuardTest.php';
$source = file_get_contents($file);
$observeAt = static function (string $anchor, string $probe) use (&$source): void {
    $source = str_replace($anchor, $probe."\n    ".$anchor, $source, $count);
    if ($count !== 1) {
        throw new RuntimeException("Expected a single anchor: $anchor");
    }
};
$observeAt('expect(User::find(', <<<'CODE'
lukkObserve('guardErase', null, [User::count(), Admin::count(), RefreshToken::where('guard', 'admin')->count()]);
CODE);
$observeAt('expect($export[\'sessions\'])', <<<'CODE'
lukkObserve('guardSessions', null, count($export['sessions']));
CODE);
// Observe the value already passed to the assertion. Resolve the PHP
// repository only once, while the original test's guard is active.
$assign = static function (string $call, string $variable) use (&$source): void {
    $source = str_replace($call, '($'.$variable.' = '.$call.')', $source, $count);
    if ($count !== 1) {
        throw new RuntimeException("Expected a single expression: $call");
    }
};
$assign('app(ExportAccount::class)($user)[\'lockouts\']', 'locks');
$source = preg_replace('/(expect\(\(\$locks = [^\n]+;)/', '$1'."\n    lukkObserve('guardLocks', null, count(\$locks));", $source);
$observeAt("expect(Passkey::find('user-cred'))", <<<'CODE'
lukkObserve('guardKeys', null, [array_column($export['passkeys'], 'credential_id'), Passkey::find('user-cred') !== null, Passkey::find('admin-cred') !== null]);
CODE);
$find = "app(PasskeyRepository::class)->findByCredentialId('admin-cred')";
$source = str_replace("expect($find)->not->toBeNull()", "expect(\$own = $find)->not->toBeNull()", $source);
$source = str_replace("expect($find)->toBeNull()", "expect(\$foreign = $find)->toBeNull()", $source);
$assign('app(PasskeyRepository::class)->credentialIdsFor($admin->getKey())', 'ids');
$assign('app(PasskeyRepository::class)->delete($admin->getKey(), \'admin-cred\')', 'deleted');
$observeAt("expect(Passkey::find('admin-cred'))->not->toBeNull();", <<<'CODE'
lukkObserve('guardLookup', null, [$own !== null, $foreign !== null, count($ids), $deleted, Passkey::find('admin-cred') !== null]);
CODE);
$observeAt("expect(app(PasskeyRepository::class)->findByCredentialId('taken-elsewhere'))", <<<'CODE'
$repo = app(PasskeyRepository::class);
lukkObserve('guardDuplicate', null, [$repo->findByCredentialId('taken-elsewhere') !== null, $repo->existsByCredentialId('taken-elsewhere')]);
CODE);
file_put_contents($file, $source);

// Never copy a hash to the observation file. Only forward short artificial
// placeholders from this unit test, or a synthetic value of the same format.
file_put_contents('tests/Pest.php', <<<'CODE'

function lukkPasswordShape($user): ?array
{
    $case = \Pest\TestSuite::getInstance()->test;
    if (!$case || !str_ends_with($case::class, '\\Unit\\PasskeyAssuranceTest')) {
        return null;
    }
    $value = (string) $user->getAuthPassword();
    $shape = match (password_get_info($value)['algoName']) {
        'bcrypt' => '$2y$10$'.str_repeat('a', 53),
        'argon2id' => '$argon2id$example',
        'argon2i' => '$argon2i$example',
        default => strlen($value) < 40 ? $value : throw new RuntimeException('Unexpected password fixture'),
    };
    $provider = config('lukk.user_provider') ?? 'users';
    $custom = config("auth.providers.$provider.driver") !== 'eloquent' || config('hashing.driver') === 'opaque';
    return [$custom, $shape];
}
CODE, FILE_APPEND);
observe('Passkeys/PasskeyAssurance', 'hasUsablePassword', '\lukkPasswordShape($user)');

require __DIR__.'/observe-lockouts.php';
require __DIR__.'/observe-guards.php';
require __DIR__.'/observe-passkeys.php';
require __DIR__.'/observe-tokens.php';
require __DIR__.'/observe-challenges.php';
require __DIR__.'/observe-commands.php';
require __DIR__.'/observe-responses.php';
require __DIR__.'/observe-registration.php';
require __DIR__.'/observe-abilities.php';
require __DIR__.'/observe-factors.php';
require __DIR__.'/observe-diagnostics.php';
require __DIR__.'/observe-http.php';
require __DIR__.'/observe-defaults.php';
require __DIR__.'/observe-sessions.php';
require __DIR__.'/observe-accounts.php';
require __DIR__.'/observe-maintenance.php';
