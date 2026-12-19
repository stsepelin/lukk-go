<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Crypt;
use Lukk\Contracts\TwoFactorProvider;
use Lukk\Lukk;
use Lukk\Support\UnclaimedSessions;
use Lukk\Tests\Fixtures\Admin;
use Lukk\Tests\MultiGuardTestCase;

uses(MultiGuardTestCase::class);

// Use the actual guard's login and refresh routes as well as the resolved
// policy. Only stable, public settings and status codes enter the fixture.
foreach (['inherited', 'overridden', 'zero'] as $name) {
    it("resolves the admin policy with $name values", function () use ($name) {
        config([
            'lukk.access_ttl' => 123, 'lukk.refresh_ttl' => 3600,
            'lukk.claim_seconds' => 300, 'lukk.grace_seconds' => 11,
            'lukk.leeway' => 9, 'lukk.fork_threshold' => 6,
            'lukk.confirm.mfa_max_age' => 600, 'lukk.confirm.ttl' => 100,
            'lukk.confirm.header' => 'X-Verify',
            'lukk.two_factor.challenge_ttl' => 90, 'lukk.two_factor.window' => 1,
            'lukk.rate_limits.two_factor.max_attempts' => 2,
            'lukk.rate_limits.login.max_attempts' => 3,
            'lukk.rate_limits.login.decay_seconds' => 19,
            'lukk.rate_limits.login.ip_max_attempts' => 100,
            'lukk.features.lockout' => true, 'lukk.lockout.max_attempts' => 8,
            'lukk.lockout.release_after' => 65, 'lukk.features.abilities' => true,
        ]);
        if ($name === 'overridden') {
            config([
                'lukk.guards.admin.access_ttl' => 420,
                'lukk.guards.admin.confirm.ttl' => 27,
                'lukk.guards.admin.rate_limits.login.max_attempts' => 2,
                'lukk.guards.admin.lockout.max_attempts' => 5,
            ]);
        } elseif ($name === 'zero') {
            config([
                'lukk.guards.admin.claim_seconds' => 0, 'lukk.guards.admin.grace_seconds' => 0,
                'lukk.guards.admin.leeway' => 0, 'lukk.guards.admin.confirm.mfa_max_age' => 0,
                'lukk.guards.admin.two_factor.window' => 0, 'lukk.guards.admin.lockout.release_after' => 0,
                'lukk.guards.admin.features.abilities' => false,
            ]);
        }
        $cfg = Lukk::guardConfig('admin');
        $admin = Admin::factory()->create();
        $credentials = ['email' => $admin->email, 'password' => 'password'];
        $login = $this->postJson('/admin/auth/login', $credentials)->assertOk();
        app('auth')->forgetGuards();
        $refresh = $this->postJson('/admin/auth/refresh', ['refresh_token' => $login->json('refresh_token')])->assertOk();
        $routes = [];
        foreach (app('router')->getRoutes() as $route) {
            if (str_starts_with($route->uri(), 'admin/auth/')) {
                $routes[] = $route->methods()[0].' /'.$route->uri();
            }
        }
        sort($routes);

        $admin->forceFill([
            'two_factor_secret' => Crypt::encryptString(app(TwoFactorProvider::class)->generateSecret()),
            'two_factor_confirmed_at' => now(),
        ])->save();
        app('auth')->forgetGuards();
        $challenge = $this->postJson('/admin/auth/login', $credentials)->assertOk()->json('challenge_token');
        // Change callers on each attempt. Only the account budget can stop this sequence.
        Lukk::rateLimitKeyUsing(fn ($request) => $request->header('X-Test-Caller', 'default'));
        $factors = [];
        for ($i = 0; $i < 3; $i++) {
            app('auth')->forgetGuards();
            $factors[] = $this->postJson('/admin/auth/two-factor-challenge', [
                'challenge_token' => $challenge, 'code' => 'invalid',
            ], ['X-Test-Caller' => 'caller-'.$i])->status();
        }
        $statuses = [];
        $credentials['password'] = 'wrong';
        for ($i = 0; $i < 4; $i++) {
            app('auth')->forgetGuards();
            $statuses[] = $this->postJson('/admin/auth/login', $credentials)->status();
        }
        $policy = [
            'login' => $login->json('expires_in'), 'refresh' => $refresh->json('expires_in'),
            'refresh_ttl' => $cfg['refresh_ttl'], 'claim' => UnclaimedSessions::window($cfg),
            'grace' => $cfg['grace_seconds'], 'leeway' => $cfg['leeway'], 'fork' => $cfg['fork_threshold'],
            'mfa' => $cfg['confirm']['mfa_max_age'], 'confirm' => $cfg['confirm']['ttl'],
            'header' => $cfg['confirm']['header'], 'challenge' => $cfg['two_factor']['challenge_ttl'],
            'window' => $cfg['two_factor']['window'], 'attempts' => $cfg['rate_limits']['login']['max_attempts'],
            'decay' => $cfg['rate_limits']['login']['decay_seconds'],
            'lockout' => $cfg['lockout']['max_attempts'], 'release' => $cfg['lockout']['release_after'],
            'abilities' => Lukk::usesAbilities('admin'), 'failures' => $statuses,
            'routes' => $routes, 'factor_failures' => $factors,
        ];
        fwrite(STDERR, PHP_EOL.'LUKK_GUARD '.json_encode(['name' => $name, 'policy' => $policy], JSON_THROW_ON_ERROR)."\n");
    });
}
