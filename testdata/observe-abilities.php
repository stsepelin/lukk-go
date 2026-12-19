<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Only compare values after PHP's Stringable conversion. Capture it once,
// including invalid bytes, without invoking application code a second time.
$file = 'src/Support/Abilities.php';
$source = str_replace('public static function fromArray(array $abilities): self', <<<'CODE'
public static function fromArray(array $abilities): self
    {
        $case = \Pest\TestSuite::getInstance()->test;
        $inputs = null;
        if ($case && $case::class === 'P\Tests\Unit\AbilitiesTest') {
            $inputs = [];
        }
        try {
            $grant = self::observedGrant($abilities, $inputs);
        } catch (InvalidArgumentException $e) {
            // A PHP type error has no equivalent on the typed []string API.
            if ($inputs !== null && !str_contains($e->getMessage(), 'abilities must be strings')) {
                \lukkObserve('fromArray', $inputs, ['error' => $e->getMessage()]);
            }
            throw $e;
        }
        if ($inputs !== null) {
            \lukkObserve('fromArray', $inputs, ['grant' => $grant->all()]);
        }
        return $grant;
    }

    private static function observedGrant(array $abilities, ?array &$inputs): self
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Grant factory changed.');
}
$source = str_replace('$ability = (string) $ability;', <<<'CODE'
$ability = (string) $ability;
            if ($inputs !== null) {
                $inputs[] = base64_encode($ability);
            }
CODE, $source, $matches);
if ($matches !== 1) {
    throw new RuntimeException('Grant conversion changed.');
}
file_put_contents($file, $source);
