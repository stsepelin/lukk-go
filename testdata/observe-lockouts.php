<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Inspect the testbench's SQLite state using PDO. Queries via Laravel would
// perturb the tests that count statements or interleave a competing writer.
file_put_contents('tests/Pest.php', <<<'CODE'

function lukkCounterRows(): ?array
{
    $pdo = \Illuminate\Support\Facades\DB::connection()->getPdo();
    if (!$pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lukk_lockouts'")->fetchColumn()) {
        return null;
    }
    return $pdo->query("SELECT subject, guard, attempts,
        unixepoch(created_at) AS first, unixepoch(updated_at) AS last, unixepoch(locked_at) AS locked
        FROM lukk_lockouts ORDER BY guard,subject")->fetchAll(PDO::FETCH_ASSOC);
}

function lukkReleaseEvents(): ?int
{
    $bus = \Illuminate\Support\Facades\Event::getFacadeRoot();
    return $bus instanceof \Illuminate\Support\Testing\Fakes\EventFake
        ? $bus->dispatched(\Lukk\Events\AccountReleased::class)->count() : null;
}
CODE, FILE_APPEND);

$file = 'src/Lockout/DatabaseLockoutRepository.php';
$body = file_get_contents($file);
foreach (['locked', 'recordFailure', 'availableIn', 'release', 'summariesForSubjects', 'forget', 'prune'] as $name) {
    $pattern = '/public function '.$name.'\([^\n]*\): [^\n]+\n    \{/';
    $body = preg_replace_callback($pattern, static function ($match) use ($name) {
        $signature = str_replace("function $name(", "function observed_$name(", $match[0]);
        $wrapper = <<<'CODE'

        $case = \Pest\TestSuite::getInstance()->test;
        if (!$case || !str_ends_with($case::class, '\\Unit\\DatabaseLockoutRepositoryTest')) {
            return $this->observed_METHOD(...func_get_args());
        }
        $input = ['args' => func_get_args(), 'limit' => $this->maxAttempts, 'after' => $this->releaseAfter,
            'now' => now()->getTimestamp() * 1000000 + now()->micro, 'rows' => \lukkCounterRows()];
        $released = \lukkReleaseEvents();
        $input['trackEvents'] = $released !== null;
        unset($GLOBALS['lukk_competing_counter']);
        $answer = $this->observed_METHOD(...func_get_args());
        $input['interleave'] = $GLOBALS['lukk_competing_counter'] ?? null;
        $output = ['result' => $answer, 'released' => $released === null ? null : \lukkReleaseEvents() - $released];
        if (in_array('METHOD', ['recordFailure', 'release', 'forget', 'prune'], true)) {
            $output['rows'] = \lukkCounterRows();
        }
        \lukkObserve('lockout.METHOD', $input, $output);
        return $answer;
    }


CODE;
        return $match[0].str_replace('METHOD', $name, $wrapper).$signature;
    }, $body, -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Expected one lockout method $name");
    }
}
file_put_contents($file, $body);

// Capture the competing write itself, independently of the release result.
// A missing row and an absent interleaving are different inputs.
$file = 'tests/Unit/DatabaseLockoutRepositoryTest.php';
$body = preg_replace_callback('/DB::table\(\x27lukk_lockouts\x27\)->(?:delete|update)\([^\n]*\);/',
    static fn ($m) => $m[0]."\n            \$GLOBALS['lukk_competing_counter'] = lukkCounterRows();",
    file_get_contents($file), -1, $changes);
if ($changes < 4) {
    throw new RuntimeException('Review lockout race fixtures');
}
file_put_contents($file, $body);

$body = str_replace("expect((new Lockout)->forceFill(['attempts' => '3'])->attempts)->toBe(3);", <<<'CODE'
expect($attempts = (new Lockout)->forceFill(['attempts' => '3'])->attempts)->toBe(3);
    lukkObserve('lockout.attempts', '3', $attempts);
CODE, $body, $changes);
if ($changes !== 1) {
    throw new RuntimeException('Unexpected counter type fixture.');
}
file_put_contents($file, $body);
