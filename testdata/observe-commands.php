<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// The test cases select their own disposable paths. Never look at the
// application .env, send key material to Go or capture arbitrary output.
$file = 'src/Console/GenerateSecretCommand.php';
$source = str_replace('public function handle(): int', <<<'CODE'
public function handle(): int
    {
        $case = \Pest\TestSuite::getInstance()->test;
        if (!$case || $case::class !== 'P\Tests\Feature\Console\GenerateSecretTest') {
            return $this->observedHandle();
        }
        $path = \secretEnvPath();
        $read = static fn () => is_file($path) ? file_get_contents($path) : null;
        $before = $read();
        $mask = static function (?string $value) use ($before): ?string {
            if ($value === null) {
                return null;
            }
            return preg_replace_callback('/^([^\n]+)$/m', static function ($match) use ($before) {
                if (in_array($match[1], ['APP_NAME=Lukk', 'LUKK_ISSUER=https://api.example.com'], true)) {
                    return $match[1];
                }
                if (!preg_match('/^(LUKK_[A-Z_]*SECRET=)(.*)$/D', $match[1], $parts)) {
                    throw new \RuntimeException('Review secret command fixture');
                }
                if ($parts[2] === 'false' || $parts[2] === '') {
                    return $match[1];
                }
                if (in_array($match[1], explode("\n", (string) $before), true)) {
                    return $parts[1].'EXISTING';
                }
                return $parts[1].(preg_match('/^[0-9a-f]{64}$/D', $parts[2]) ? 'GENERATED' : 'INVALID');
            }, $value);
        };
        $args = [$this->stringOption('guard'), $this->option('force'), $this->option('show'), $mask($before)];
        $status = $this->observedHandle();
        \lukkObserve('cliSecret', $args, [$status, $mask($read())]);
        return $status;
    }

    private function observedHandle(): int
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Review secret command signature');
}
file_put_contents($file, $source);

$file = 'src/Console/GenerateKeysCommand.php';
$source = str_replace('public function handle(): int', <<<'CODE'
public function handle(): int
    {
        $status = $this->observedHandle();
        $case = \Pest\TestSuite::getInstance()->test;
        if ($case && $case::class === 'P\Tests\Feature\Console\GenerateKeysTest') {
            $input = [$this->stringOption('algorithm'), $this->stringOption('kid')];
            if ($status !== self::SUCCESS) {
                \lukkObserve('cliKeygen', $input, [$status]);
            } else {
                $GLOBALS['lukk_key_options'] = $input;
            }
        }
        return $status;
    }

    private function observedHandle(): int
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Review key generation signature');
}
file_put_contents($file, $source);

$file = 'tests/Feature/Console/GenerateKeysTest.php';
$source = str_replace('Artisan::output()', 'lukkKeyOutput(Artisan::output())', file_get_contents($file), $matches);
if ($matches !== 2) {
    throw new RuntimeException('Review key generation output');
}
file_put_contents($file, $source.<<<'CODE'

function lukkKeyOutput(string $output): string
{
    $input = $GLOBALS['lukk_key_options'];
    $text = preg_replace('/-----BEGIN (PRIVATE|PUBLIC) KEY-----.+?-----END \1 KEY-----/s', '<$1>', $output, -1, $matches);
    if ($matches !== 2 || str_contains($text, '-----') || preg_match('/[A-Za-z0-9+\/]{40}/', $text)) {
        throw new RuntimeException('Could not isolate key generation instructions');
    }
    if ($input[1] === '') {
        $text = preg_replace('/\bk[0-9a-f]{8}\b/', '<id>', $text);
    }
    lukkObserve('cliKeygen', $input, [0, $text]);
    return $output;
}
CODE);
