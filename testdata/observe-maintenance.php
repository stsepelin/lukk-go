<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

(static function () {
    $file = 'src/Console/ReleaseLockoutCommand.php';
    $source = str_replace(['->error(', '->warn('], ['->error($message = ', '->warn($message = '], file_get_contents($file), $messages);
    $source = str_replace('return self::FAILURE;', <<<'CODE'
if (\Pest\TestSuite::getInstance()->test instanceof \P\Tests\Feature\Console\ReleaseLockoutTest &&
                ($purpose === 'sessions' || ($purpose === 'confirm' && in_array($this->stringArgument('subject'), ['42', ''], true)))) {
                \lukkObserve('cliRelease', [$purpose, $this->stringArgument('subject')], [self::FAILURE, $message]);
            }
            return self::FAILURE;
CODE, $source, $returns);
    if ($messages !== 2 || $returns !== 2) {
        throw new RuntimeException('Unexpected lockout command output.');
    }
    file_put_contents($file, $source);

    $file = 'src/Console/PruneTokensCommand.php';
    $source = str_replace('$this->info(', '$this->info($messages[] = ', file_get_contents($file), $messages);
    $source = str_replace('return self::SUCCESS;', <<<'CODE'
$case = \Pest\TestSuite::getInstance()->test;
        if ($case instanceof \P\Tests\Feature\Console\PruneTest && !str_contains($case->name(), 'prunes_expired_tokens')) {
            $mode = \Illuminate\Support\Facades\Schema::hasTable('refresh_tokens')
                ? 'empty' : (config('database.connections.lukk_other') ? 'other' : 'missing');
            \lukkObserve('cliPrune', [$mode], [self::SUCCESS, $messages]);
        }
        return self::SUCCESS;
CODE, $source, $returns);
    if ($messages !== 3 || $returns !== 1) {
        throw new RuntimeException('Unexpected prune command output.');
    }
    file_put_contents($file, $source);
})();
