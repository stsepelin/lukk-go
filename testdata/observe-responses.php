<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Anchor the cookie expiry and its observation to the same second.
file_put_contents('tests/Unit/ResponseTest.php', <<<'CODE'

beforeEach(function () {
    $this->freezeSecond();
});
CODE, FILE_APPEND);

// Preserve field presence and check that each token went to the right
// transport. Only the equality tests leave the fixture.
file_put_contents('tests/Pest.php', <<<'CODE'

function lukkObserveResponse(string $op, $response, $request, ?\Lukk\Support\TokenPair $pair, bool $clear): void
{
    $case = \Pest\TestSuite::getInstance()->test;
    if (!$case || $case::class !== 'P\Tests\Unit\ResponseTest') {
        return;
    }
    if ($op === 'EmailVerification') {
        lukkObserve('verifyResponse', [(string) config('lukk.email_verification.frontend_url'), $request->wantsJson()],
            [$response->getStatusCode(), $response->headers->get('Location', '')]);
        return;
    }
    $cfg = \Lukk\Lukk::guardConfig();
    $now = now()->getTimestamp();
    $input = ['guard' => \Lukk\Lukk::currentGuard(), 'cookie' => (bool) ($cfg['cookie_mode'] ?? false),
        'secure' => $cfg['cookie']['secure'] ?? true, 'ttl' => $cfg['refresh_ttl'] ?? 2592000,
        'now' => $now, 'expires' => $pair?->refreshExpiresAt, 'seconds' => $pair?->expiresIn, 'clear' => $clear];
    $result = ['status' => $response->getStatusCode(), 'cookies' => []];
    if ($pair !== null) {
        $body = $response->getData(true);
        $result['body'] = [$body['access_token'] === $pair->accessToken, $body['token_type'], $body['expires_in'],
            array_key_exists('refresh_token', $body) ? $body['refresh_token'] === $pair->refreshToken : null];
        $result['cache'] = [$response->headers->get('Cache-Control'), $response->headers->get('Pragma', '')];
    }
    foreach ($response->headers->getCookies() as $cookie) {
        $expires = $cookie->getExpiresTime();
        $result['cookies'][] = [$cookie->getName(), (string) $cookie->getValue() === (string) $pair?->refreshToken,
            $cookie->getPath(), (string) $cookie->getDomain(), $cookie->isSecure(), $cookie->isHttpOnly(),
            $cookie->getSameSite(), $expires && $expires < $now ? -1 : $expires];
    }
    lukkObserve('response.'.$op, $input, $result);
}
CODE, FILE_APPEND);
foreach (['Login', 'Refresh', 'Logout', 'EmailVerification'] as $name) {
    $file = "src/Http/Responses/{$name}Response.php";
    $source = preg_replace_callback('/public function toResponse\(\$request\): [^\n]+\n    \{/',
        static function ($match) use ($name) {
            $pair = in_array($name, ['Login', 'Refresh'], true) ? '$this->pair' : 'null';
            $clear = $name === 'Logout' ? '$this->clearRefreshCookie' : 'false';
            return $match[0]."\n        \$response = \$this->observedResponse(\$request);\n".
                "        \\lukkObserveResponse('$name', \$response, \$request, $pair, $clear);\n        return \$response;\n    }\n\n    ".
                str_replace('public function toResponse', 'private function observedResponse', $match[0]);
        }, file_get_contents($file), -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Review $name response");
    }
    file_put_contents($file, $source);
}

$file = 'src/Http/Resources/UserResource.php';
$source = str_replace('public function toArray(Request $request): array', <<<'CODE'
public function toArray(Request $request): array
    {
        $data = $this->observedArray($request);
        $case = \Pest\TestSuite::getInstance()->test;
        if ($case && $case::class === 'P\Tests\Unit\UserResourceTest') {
            $user = $this->resource;
            $input = [$user->getAuthIdentifier(), $user instanceof MustVerifyEmail ? $user->hasVerifiedEmail() : null,
                get_class($this) === self::class ? null : $user->email];
            \lukkObserve('userResource', $input, $data);
        }
        return $data;
    }

    private function observedArray(Request $request): array
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Review user resource method');
}
file_put_contents($file, $source);
