<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Validation\Rules\Password;
use Lukk\Contracts\LoginResponse;
use Lukk\Http\Middleware\ForceJsonRequest;
use Lukk\Http\Resources\UserResource;
use Lukk\Lukk;
use Lukk\Support\RefreshCookie;
use Lukk\Support\TokenPair;
use Lukk\Tests\Fixtures\User;
use PragmaRX\Google2FA\Google2FA;

$scenarios = json_decode(file_get_contents(__DIR__.'/scenarios.json'), true, flags: JSON_THROW_ON_ERROR);
foreach ($scenarios as $name => $steps) {
    it("matches the shared HTTP contract for $name", function () use ($name, $steps) {
        Notification::fake();
        Route::middleware([ForceJsonRequest::class, 'auth:api'])->get('/auth/user', fn () => new UserResource(request()->user()));
        config([
            'lukk.passkeys.rp_id' => 'localhost',
            'lukk.passkeys.rp_name' => 'Lukk',
            'lukk.passkeys.origins' => ['https://localhost'],
            'lukk.registration.login' => $name !== 'registerOnly',
            'lukk.email_verification.block_unverified_login' => in_array($name, ['blocked', 'verifiedLogin'], true),
        ]);
        $cookieMode = str_starts_with($name, 'cookie');
        config(['lukk.cookie_mode' => $cookieMode, 'lukk.cookie.secure' => $name !== 'cookieLocal']);
        if ($name === 'cookieCustom') {
            config(['lukk.cookie.refresh_name' => 'session']);
        }
        $rehash = in_array($name, ['rehashDefault', 'rehashDisabled'], true);
        if ($rehash) {
            config(['hashing.bcrypt.rounds' => 5]);
            if ($name === 'rehashDisabled') {
                config(['hashing.rehash_on_login' => false]);
            }
            app('hash')->forgetDrivers();
        }
        if ($name === 'customLoginResponse') {
            app()->bind(LoginResponse::class, fn ($app, array $params) => new class($params['pair']) implements LoginResponse
            {
                public function __construct(private TokenPair $pair) {}

                public function toResponse($request)
                {
                    return response()->json(['custom' => true, 'at' => $this->pair->accessToken]);
                }
            });
        }
        if ($name === 'customCredentials') {
            Lukk::authenticateUsing(fn ($request) => $request->input('ticket') === 'approved' ? User::firstOrFail() : null);
        }
        if ($name === 'customPasswordPolicy') {
            Lukk::registerValidation(fn () => [
                'name' => ['required', 'string'],
                'email' => ['required', 'email'],
                'password' => ['required', 'string', 'confirmed', 'min:8'],
            ]);
        }
        if ($name === 'customRegistration') {
            Lukk::registerValidation(fn () => [
                'invite' => ['required', 'in:approved'],
                'email' => ['required', 'email'],
                'password' => ['required', 'string', 'min:8'],
            ]);
            Lukk::registerUsing(fn (array $input) => User::create([
                'name' => 'Invited',
                'email' => $input['email'],
                'password' => bcrypt($input['password']),
            ]));
        }
        if (str_starts_with($name, 'coIssuer')) {
            config(['lukk.claim_seconds' => 600]);
        }
        if (in_array($name, ['claimTTL', 'claimFloor'], true)) {
            config(['lukk.claim_seconds' => 10, 'lukk.access_ttl' => $name === 'claimFloor' ? 30 : 900]);
        }
        if (in_array($name, ['mfaZero', 'mfaAge'], true)) {
            config(['lukk.confirm.mfa_max_age' => $name === 'mfaZero' ? 0 : 60]);
        }
        if (str_starts_with($name, 'lockout')) {
            config(['lukk.features.lockout' => true, 'lukk.lockout.max_attempts' => 3, 'lukk.lockout.release_after' => 60]);
        }
        $timed = (bool) array_filter($steps, fn (array $step) => isset($step['advance']));
        $this->freezeSecond();
        $saved = [];
        $cookies = [];
        foreach ($steps as $i => $step) {
            if (isset($step['advance'])) {
                $this->travel($step['advance'])->seconds();
            }
            app('auth')->forgetGuards();
            $headers = [];
            foreach (['access' => 'Authorization', 'proof' => 'X-Lukk-Confirmation'] as $field => $header) {
                if (isset($step[$field])) {
                    $headers[$header] = $field === 'access'
                        ? 'Bearer '.$saved[$step[$field]]['access_token']
                        : $saved[$step[$field]]['confirmation_token'];
                }
            }
            if (isset($step['external'])) {
                $cfg = Lukk::guardConfig();
                $now = now()->getTimestamp();
                $claims = [
                    'iss' => $cfg['issuer'], 'aud' => $cfg['audience'], 'sub' => (string) User::firstOrFail()->getKey(),
                    'iat' => $now, 'nbf' => $now, 'exp' => $now + 600, ...$step['external'],
                ];
                foreach ($step['omit'] ?? [] as $field) {
                    unset($claims[$field]);
                }
                $headers['Authorization'] = 'Bearer '.JWT::encode($claims, $cfg['secret'], $cfg['algorithm'], head: ['typ' => 'at+jwt']);
            }
            if (isset($step['legacyPassword'])) {
                User::query()->update(['password' => password_hash('password', PASSWORD_BCRYPT, ['cost' => 4])]);
            }
            if (isset($step['replacePassword'])) {
                User::firstOrFail()->forceFill(['password' => bcrypt('changed1')])->save();
            }
            if ($cookieMode) {
                $value = isset($step['cookie']) ? $cookies[$step['cookie']] : '';
                $this->withCredentials()->withUnencryptedCookie(RefreshCookie::name(), $value);
            }
            $body = $step['body'] ?? [];
            if (isset($step['refresh'])) {
                $body['refresh_token'] = $saved[$step['refresh']]['refresh_token'];
            }
            if (isset($step['reset']) || isset($step['resetNumber'])) {
                $delivery = $step['resetNumber'] ?? 1;
                $body['token'] = Notification::sent(User::firstOrFail(), ResetPassword::class)->values()->get($delivery - 1)->token;
            }
            if (isset($step['otp'])) {
                $body['code'] = app(Google2FA::class)->getCurrentOtp(User::firstOrFail()->twoFactorSecret());
            }
            if (isset($step['challenge'])) {
                $body['challenge_token'] = $saved[$step['challenge']]['challenge_token'];
                $body['recovery_code'] = $saved[$step['recovery']]['recovery_codes'][0];
            }
            $path = '/auth/'.$step['path'];
            if (isset($step['verify'])) {
                $user = User::firstOrFail();
                $mode = $step['verify'];
                $path = URL::temporarySignedRoute('lukk.verification.verify', now()->addSeconds($mode === 'expired' ? -1 : 3600), [
                    'id' => $mode === 'wrongUser' ? 99 : $user->getKey(),
                    'hash' => sha1($mode === 'wrongHash' ? 'other@example.com' : $user->getEmailForVerification()),
                ]);
                if ($mode === 'tamper') {
                    $path .= '&unexpected=1';
                }
            }
            // Laravel's test clock and Firebase's token clock are independent.
            $original = JWT::$timestamp;
            $passwordPolicy = Password::$defaultCallback;
            try {
                if ($name === 'applicationPasswordPolicy') {
                    Password::defaults(fn () => Password::min(10)->mixedCase()->numbers());
                }
                JWT::$timestamp = now()->getTimestamp();
                $response = $this->json($step['method'] ?? 'POST', $path, $body, $headers);
            } finally {
                JWT::$timestamp = $original;
                Password::$defaultCallback = $passwordPolicy;
            }
            $payload = $response->status() === 204 ? [] : $response->json();
            if (isset($step['save'])) {
                $saved[$step['save']] = $payload;
            }
            $this->assertLessThan(500, $response->status());
            // Account deletion also carries these headers on its empty 204.
            // The user resource and the custom login renderer belong to the host.
            if ($step['path'] === 'jwks') {
                $response->assertHeader('Cache-Control', 'max-age=3600, public')->assertHeader('Content-Type', 'application/jwk-set+json');
            } elseif ($response->isSuccessful() && $step['path'] !== 'user' && !isset($payload['custom'])
                && ($response->status() !== 204 || $step['path'] === 'account')) {
                $response->assertHeader('Cache-Control', 'no-store, private')->assertHeader('Pragma', 'no-cache');
            }
            // Only compare public structure and stable values. Never log credentials.
            $fields = array_keys($payload);
            $errors = array_keys($payload['errors'] ?? []);
            sort($fields);
            sort($errors);
            $values = array_intersect_key($payload, array_flip(['message', 'errors', 'status', 'two_factor', 'reason', 'expires_in', 'token_type', 'registered', 'requires_verification', 'remaining', 'total']));
            if ($rehash) {
                $values['bcrypt_cost'] = password_get_info(User::firstOrFail()->getAuthPassword())['options']['cost'];
            }
            if (isset($payload['data'])) {
                $values['data'] = $payload['data'];
            }
            if (isset($payload['access_token'])) {
                $claims = json_decode(JWT::urlsafeB64Decode(explode('.', $payload['access_token'])[1]), true, flags: JSON_THROW_ON_ERROR);
                $values['access_claims'] = [
                    'keys' => array_keys($claims), 'amr' => $claims['amr'] ?? null,
                    'lifetime' => $claims['exp'] - $claims['iat'],
                    'subject_string' => is_string($claims['sub']),
                    'audience_string' => is_string($claims['aud']),
                ];
                sort($values['access_claims']['keys']);
            }
            if (isset($payload['sessions'])) {
                $values['session_details'] = array_map(fn ($entry) => [
                    'amr' => $entry['amr'], 'authenticated' => $entry['authenticated_at'] !== null,
                    'rotated' => $entry['last_rotated_at'] !== null, 'revoked' => $entry['revoked_at'] !== null,
                ], $payload['sessions']);
                sort($values['session_details']);
                $values['locks'] = array_map(fn ($entry) => [
                    'purpose' => $entry['purpose'], 'attempts' => $entry['attempts'], 'locked' => $entry['locked_at'] !== null,
                ], $payload['lockouts']);
                sort($values['locks']);
                $values['two_factor']['confirmed_at'] = $values['two_factor']['confirmed_at'] !== null;
            }
            if ($timed && $response->headers->has('Retry-After')) {
                $values['retry_seconds'] = $response->headers->get('Retry-After');
            }
            if ($response->headers->has('WWW-Authenticate')) {
                $values['challenge'] = $response->headers->get('WWW-Authenticate');
            }
            if ($cookieMode) {
                $sent = $response->headers->getCookies();
                if (count($sent) > 1) {
                    throw new RuntimeException('Unexpected cookie count');
                }
                if ($sent !== []) {
                    $cookie = $sent[0];
                    $values['cookie'] = [$cookie->getName(), $cookie->isSecure(), $cookie->isHttpOnly(),
                        $cookie->getPath(), (string) $cookie->getDomain(), $cookie->getSameSite(), $cookie->isCleared()];
                    if (isset($step['save'])) {
                        $cookies[$step['save']] = $cookie->getValue();
                    }
                }
            }
            foreach (['account', 'options', 'password_reset', 'sessions'] as $key) {
                if (isset($payload[$key])) {
                    $keys = array_keys($key === 'sessions' ? $payload[$key][0] : $payload[$key]);
                    sort($keys);
                    $values[$key] = $keys;
                }
            }
            fwrite(STDERR, 'LUKK_RESULT '.json_encode([
                'name' => $name, 'step' => $i, 'code' => $response->status(),
                'fields' => $fields, 'errors' => $errors, 'values' => (object) $values,
                'retry' => $response->headers->has('Retry-After'),
            ], JSON_THROW_ON_ERROR)."\n");
        }
    });
}
