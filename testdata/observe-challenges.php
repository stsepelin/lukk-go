<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Capture synthetic calls in this unit suite only. Alias unpredictable
// ceremony IDs locally. Group nested pulls into the same concurrent step.
$file = 'src/Passkeys/PasskeyChallengeStore.php';
$source = file_get_contents($file);
$wrapper = <<<'CODE'

    private static function observeChallenge(string $operation, array $args, \Closure $call): mixed
    {
        $case = \Pest\TestSuite::getInstance()->test;
        if (!$case || $case::class !== 'P\Tests\Unit\PasskeyChallengeStoreTest') {
            return $call();
        }

        static $current, $steps, $ids, $pending, $answers;
        if ($current !== $case->name()) {
            $current = $case->name();
            $steps = $ids = $answers = [];
            $pending = false;
        }
        if ($operation === 'generate') {
            $value = $call();
            \lukkObserve('pkNonce', null, [strlen($value), strlen(base64_decode(strtr($value, '-_', '+/'), true)), preg_match('/^[a-zA-Z0-9_-]+$/D', $value) === 1]);
            return $value;
        }
        $user = str_ends_with($operation, 'User');
        $step = ['operation' => $operation, 'time' => now()->getTimestamp()];
        if (str_starts_with($operation, 'put')) {
            $result = $call();
            if (!$user) {
                $step['id'] = $ids[$result] = count($ids) + 1;
            }
            $step['payload'] = end($args);
            $steps[] = $step;
            return $result;
        }
        if (!$user) {
            $step['id'] = $ids[$args[0]] ?? ($args[0] === '' ? -1 : 0);
        }
        $nested = $pending;
        $pending = true;
        $result = $call();
        $answers[] = $result;
        if (!$nested) {
            $step['readers'] = count($answers);
            $steps[] = $step;
            sort($answers);
            \lukkObserve('pkRedemption', $steps, $answers);
            $pending = false;
            $answers = [];
        }
        return $result;
    }
CODE;
foreach (['generate','putForUser','pullForUser','putForCeremony','pullForCeremony'] as $name) {
    $source = preg_replace_callback('/public function '.$name.'\([^\n]*\): [^\n]+\n    \{/',
        static function ($match) use ($name) {
            $method = str_replace("public function $name(", "private function original_$name(", $match[0]);
            $return = $name === 'putForUser' ? '' : 'return ';
            return $match[0]."\n        \$args = func_get_args();\n        {$return}self::observeChallenge('$name', \$args, fn () => \$this->original_$name(...\$args));\n    }\n\n    ".$method;
        }, $source, -1, $changes);
    if ($changes !== 1) {
        throw new RuntimeException("Expected one challenge method $name");
    }
}
file_put_contents($file, substr($source, 0, strrpos($source, '}')).$wrapper."\n}\n");
