<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Routing\RouteCollection;
use Illuminate\Routing\UrlGenerator;

require __DIR__.'/../../lukk/vendor/autoload.php';

$input = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
$routes = new RouteCollection;
$routes->add((new Route(['GET'], 'auth/email/verify/{id}/{hash}', fn () => null))->name('lukk.verification.verify'));
$urls = new UrlGenerator($routes, Request::create('https://test.example'));
$urls->setKeyResolver(fn () => $input['key']);
$expected = $urls->temporarySignedRoute('lukk.verification.verify', new DateTimeImmutable('@'.$input['expires']), [
    'id' => 1,
    'hash' => sha1('user@example.com'),
]);
echo json_encode([
    'url' => $expected,
    'verified' => $urls->hasValidSignature(Request::create($input['url'])),
], JSON_THROW_ON_ERROR);
