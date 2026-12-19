<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Lukk\Contracts\LockoutRepository;
use Lukk\Tests\Fixtures\User;

it('records stable maintenance command results without key material', function () {
    config([
        'lukk.features.lockout' => true,
        'lukk.lockout.max_attempts' => 2,
        'lukk.lockout.release_after' => 30,
        'lukk.refresh_ttl' => 60,
    ]);
    $user = User::factory()->create(['email' => 'user@example.com']);
    $lockouts = app(LockoutRepository::class);
    $failure = fn () => $lockouts->recordFailure('login', 'id:'.$user->getKey(), 'api');
    $release = ['subject' => ' USER@example.com ', '--purpose' => ' login '];
    $rows = [];
    $run = function (string $name, string $command, array $args = []) use (&$rows): void {
        $exit = Artisan::call('lukk:'.$command, $args);
        $output = trim(Artisan::output());
        if ($command === 'secret') {
            expect(preg_match('/^[0-9a-f]{64}$/D', $output))->toBe(1);
            $output = 'hex-256';
        } elseif ($command === 'keygen' && $exit === 0) {
            // Allowlist public env lines. Neither the PEM nor its contents enter the trace.
            preg_match_all('/^LUKK_[A-Z_]+=.*$/m', $output, $matches);
            expect($matches[0])->toHaveCount(4);
            $output = implode("\n", $matches[0]);
        } else {
            $output = preg_replace('/^(INFO|ERROR|WARN) +/m', '', $output);
        }
        $rows[$name] = [$exit, $output];
    };
    $run('missing', 'release', $release);
    $run('invalid', 'release', ['subject' => '42', '--purpose' => 'sessions']);
    $failure();
    $run('partial', 'release', $release);
    $failure();
    $failure();
    $run('held', 'release', $release);
    $failure();
    $failure();
    $this->travel(31)->seconds();
    $run('expired', 'release', $release);
    start()($user->getKey());
    $run('active', 'prune');
    $this->travel(61)->seconds();
    $run('pruned', 'prune');
    $run('secret', 'secret', ['--show' => true]);
    $run('keys', 'keygen', ['--algorithm' => 'es256', '--kid' => 'next']);
    $run('unsupported', 'keygen', ['--algorithm' => 'hs256']);
    fwrite(STDERR, PHP_EOL.'LUKK_COMMAND '.json_encode($rows, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)."\n");
});
