<?php

declare(strict_types=1);

if (!function_exists('observe') || !is_file('../names')) {
    throw new RuntimeException('Run through the private case observer.');
}

// Only method/parameter names and protection flags cross the boundary.
// Do not collect stack frames, model attributes or serialized jobs.
$file = 'tests/Unit/SensitiveParameterTest.php';
$source = str_replace('    expect($reflected->getAttributes', <<<'CODE'
    lukkObserve('sensitive', [class_basename($class), $method, $parameter], $reflected->getAttributes(SensitiveParameter::class) !== []);
    expect($reflected->getAttributes
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Sensitive parameter fixture changed.');
}
$source = str_replace('        assert(isset($frame', <<<'CODE'
        lukkObserve('rotationTrace', null, !collect($e->getTrace())->flatMap(fn ($f) => $f['args'] ?? [])->contains($pair->refreshToken));
        assert(isset($frame
CODE, $source);
file_put_contents($file, $source);

$file = 'tests/Unit/QueuedEventSerializationTest.php';
$source = str_replace('    expect($restored->user)', <<<'CODE'
    lukkObserve('queuedEvent', class_basename($restored), [
        str_contains($payload, ModelIdentifier::class) && $restored->user->getKey() === $user->getKey(),
        !str_contains($payload, $user->password) && !str_contains($payload, $user->two_factor_secret) && !str_contains($payload, 'recoverycodehash'),
    ]);
    expect($restored->user)
CODE, file_get_contents($file), $matches);
if ($matches !== 1) {
    throw new RuntimeException('Queued event fixture changed.');
}
$source = str_replace('        return str_contains($payload', <<<'CODE'
        lukkObserve('queuedListener', class_basename(PasswordChanged::class), [
            str_contains($payload, ModelIdentifier::class), !str_contains($payload, $user->password),
        ]);
        return str_contains($payload
CODE, $source);
file_put_contents($file, $source);
