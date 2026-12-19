<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Lukk\Events\PasskeyCloneDetected;
use Lukk\Tests\Fixtures\User;
use Lukk\Tests\Fixtures\UserVerifyingAuthenticator;
use WebauthnEmulator\CredentialRepository\InMemoryRepository;

// The emulator returns padded base64. The browser sends unpadded base64url.
function lukkBrowserCredential(mixed $value): mixed
{
    return is_array($value)
        ? array_map('lukkBrowserCredential', $value)
        : (is_string($value) ? rtrim(strtr($value, '+/', '-_'), '=') : $value);
}

beforeEach(function () {
    config([
        'lukk.passkeys.rp_id' => 'localhost',
        'lukk.passkeys.rp_name' => 'Lukk',
        'lukk.passkeys.origins' => ['https://localhost'],
    ]);
    $this->access = User::factory()->create()->startSession()->accessToken;
    $this->credentials = new InMemoryRepository;
    $this->device = new UserVerifyingAuthenticator($this->credentials);
    $headers = confirmedHeaders($this->access);
    $options = $this->withToken($this->access)->withHeaders($headers)
        ->postJson('/auth/passkeys/registration-options')->assertOk()->json();
    $credential = lukkBrowserCredential($this->device->getAttestation($options, 'https://localhost'));
    $this->withToken($this->access)->withHeaders($headers)
        ->postJson('/auth/passkeys', ['credential' => $credential])->assertNoContent();
});

it('refuses a signed passkey confirmation from a frame or for a different handle', function (bool $framed) {
    $start = $this->withToken($this->access)->postJson('/auth/confirm-passkey/options')->assertOk()->json();
    $assertion = lukkBrowserCredential($this->device->getAssertion(
        'localhost', null, $start['options']['challenge'], 'https://localhost', ['crossOrigin' => $framed],
    ));
    if (! $framed) {
        $assertion['response']['userHandle'] = lukkBrowserCredential(base64_encode('different-owner'));
    }
    $this->withToken($this->access)->postJson('/auth/confirm-passkey', [
        'ceremony_id' => $start['ceremony_id'],
        'credential' => $assertion,
    ])->assertStatus(422)->assertJsonMissingPath('confirmation_token');
})->with(['cross-origin frame' => true, 'wrong handle' => false]);

it('detects a repeated nonzero counter on a freshly signed assertion', function () {
    Event::fake([PasskeyCloneDetected::class]);
    $key = array_values($this->credentials->get('localhost'))[0];
    $login = function () use ($key) {
        $start = $this->postJson('/auth/passkeys/login-options')->assertOk()->json();
        $key->signCount = 5;

        return $this->postJson('/auth/passkeys/login', [
            'ceremony_id' => $start['ceremony_id'],
            'credential' => lukkBrowserCredential($this->device->getAssertion(
                'localhost', null, $start['options']['challenge'], 'https://localhost',
            )),
        ]);
    };
    $login()->assertOk()->assertJsonStructure(['access_token']);
    Event::assertNotDispatched(PasskeyCloneDetected::class);
    $login()->assertStatus(422)->assertJsonMissingPath('access_token');
    Event::assertDispatchedTimes(PasskeyCloneDetected::class, 1);
});
