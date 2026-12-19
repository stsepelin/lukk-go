<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Note the simulated permission failure at the point the fixture injects it.
// Direct PDO reads keep the fixture's query listener and transaction count intact.
$file = 'tests/Unit/RegisterActionTest.php';
$source = str_replace("throw new QueryException('sqlite', 'select exists",
    "\$GLOBALS['lukkLockDenied'] = true;\n            throw new QueryException('sqlite', 'select exists",
    file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Registration locking fixture changed.');
}
file_put_contents($file, $source);

$file = 'src/Actions/Register.php';
$source = str_replace('public function __invoke(array $payload): Authenticatable', <<<'CODE'
public function __invoke(array $payload): Authenticatable
    {
        $case = \Pest\TestSuite::getInstance()->test;
        if (!$case || $case::class !== 'P\Tests\Unit\RegisterActionTest' || ($payload['email'] ?? null) !== 'dup@example.com') {
            return $this->observedRegistration($payload);
        }
        $db = \Illuminate\Support\Facades\DB::connection();
        $level = $db->transactionLevel();
        $count = static fn () => (int) $db->getPdo()->query("SELECT count(*) FROM users WHERE email = 'dup@example.com'")->fetchColumn();
        $before = $count();
        $GLOBALS['lukkLockDenied'] = false;
        try {
            return $this->observedRegistration($payload);
        } catch (ValidationException|UniqueConstraintViolationException $e) {
            $after = $count();
            $mode = $before ? 'duplicate' : ($after ? 'winner' : ($GLOBALS['lukkLockDenied'] ? 'denied' : 'unrelated'));
            $result = $e instanceof ValidationException ? [$e->status, $e->errors()] : ['unique'];
            \lukkObserve('registrationConflict', [
                'mode' => $mode, 'email' => $payload['email'], 'message' => __('validation.unique'),
                'attribute' => __('validation.attributes.email'),
            ], [$result, $after, $db->transactionLevel() === $level]);
            throw $e;
        }
    }

    private function observedRegistration(array $payload): Authenticatable
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Registration action changed.');
}
file_put_contents($file, $source);

// The real PostgreSQL races establish a snapshot on one connection and
// commit a competing write on another. Preserve both the original calls
// and the caller's own commit or rollback checks.
$file = 'tests/Concurrency/RegisterRaceTest.php';
$source = str_replace('(new Register(User::class, \'email\'))($payload)', 'observedRegistrationRace($payload)', file_get_contents($file), $matches);
if ($matches !== 4) {
    throw new RuntimeException('Unexpected registration race fixtures.');
}
$source .= <<<'CODE'

function observedRegistrationRace(array $payload)
{
    $db = DB::connection();
    $level = $db->transactionLevel();
    $repeatable = $db->getPdo()->query('SHOW transaction_isolation')->fetchColumn() === 'repeatable read';
    // At REPEATABLE READ the snapshot is still the one established
    // before the competing insert or update.
    $visible = $repeatable && DB::table('users')->where('email', $payload['email'])->exists();
    try {
        return (new Register(User::class, 'email'))($payload);
    } catch (ValidationException|UniqueConstraintViolationException $e) {
        $outcome = $e instanceof ValidationException ? [$e->status, $e->errors()] : ['unique'];
        lukkObserve('registrationRace', ['caller' => $level > 0, 'repeatable' => $repeatable, 'visible' => $visible],
            [$outcome, $db->transactionLevel() === $level]);
        throw $e;
    }
}
CODE;
file_put_contents($file, $source);
