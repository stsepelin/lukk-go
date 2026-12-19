<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Preserve the actual provider calls. No seed, URI or code is written
// to the trace. Go generates its own enrollment and matching code.
$file = 'tests/Unit/TwoFactorProviderTest.php';
$source = str_replace('expect(totp()->generateSecret())', 'expect($seed = totp()->generateSecret())', file_get_contents($file));
$source = str_replace('->toHaveLength(32);', <<<'CODE'
->toHaveLength(32);
    lukkObserve('otpGenerate', null, [strlen($seed), preg_match('/^[A-Z2-7]+$/D', $seed) === 1]);
CODE, $source);
$source = str_replace("->toStartWith('otpauth://totp/');", <<<'CODE'
->toStartWith('otpauth://totp/');
    parse_str(parse_url($uri, PHP_URL_QUERY), $params);
    lukkObserve('otpProvision', null, [
        str_starts_with($uri, 'otpauth://totp/'.rawurlencode($params['issuer']).':user%40example.com?'),
        strlen($params['secret']), $params['algorithm'], $params['digits'], $params['period'],
    ]);
CODE, $source);
$source = str_replace('totp()->verify($secret, $code)', 'observedOtp(totp(), $secret, $code, "current")', $source, $matches);
if ($matches !== 3) {
    throw new RuntimeException('OTP acceptance fixture changed.');
}
$source = str_replace([
    'totpOn($cache)->verify($secret, $code)',
    'totp()->verify($secret, \'000000\')',
    'totp()->verify(\'not base32!\', \'123456\')',
    'totp()->verify(\'ABC\', \'123456\')',
], [
    'observedOtp(totpOn($cache), $secret, $code, "current")',
    'observedOtp(totp(), $secret, "000000", "wrong")',
    'observedOtp(totp(), "not base32!", "123456", "invalid")',
    'observedOtp(totp(), "ABC", "123456", "short")',
], $source);
$source .= <<<'CODE'

function observedOtp(TwoFactorProvider $provider, #[SensitiveParameter] string $seed, #[SensitiveParameter] string $code, string $kind): bool
{
    static $histories = null;
    $histories ??= new WeakMap;
    $test = \Pest\TestSuite::getInstance()->test;
    $history = $histories[$test] ?? [];
    $result = $provider->verify($seed, $code);
    $history[] = $kind;
    $histories[$test] = $history;
    lukkObserve('otpVerify', $history, $result);
    return $result;
}
CODE;
file_put_contents($file, $source);

$file = 'tests/Unit/RecoveryCodesTest.php';
$source = str_replace('app(DisableTwoFactor::class)($user', 'observedFactorRemoval($user', file_get_contents($file), $matches);
if ($matches !== 2) {
    throw new RuntimeException('Removal fixture changed.');
}
$source .= <<<'CODE'

function observedFactorRemoval(User $user, ?Closure $removed = null): bool
{
    $input = ['seed' => $user->two_factor_secret !== null, 'confirmed' => $user->two_factor_confirmed_at !== null,
        'callback' => $removed !== null];
    $ran = 0;
    $result = app(DisableTwoFactor::class)($user, $removed === null ? null : function () use ($removed, &$ran) {
        $ran++;
        $removed();
    });
    $user->refresh();
    lukkObserve('otpDisable', $input, [$result, $user->two_factor_secret === null,
        $user->two_factor_confirmed_at === null, $user->two_factor_recovery_codes === null, $removed ? $ran : null]);
    return $result;
}
CODE;
file_put_contents($file, $source);
