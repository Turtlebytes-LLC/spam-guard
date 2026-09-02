<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\CloakedLinkRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('scores a link parked on free hosting', function (): void {
    $analysis = new SpamAnalysis(
        'a@example.com',
        'Amy',
        'Is this your listing? https://check.yoururl.workers.dev/example.com',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new CloakedLinkRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(20.0);
});

it('scores a cloaking host only once', function (): void {
    $analysis = new SpamAnalysis(
        'a@example.com',
        'Amy',
        'See https://a.netlify.app/x and https://b.netlify.app/y and https://c.vercel.app/z',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new CloakedLinkRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(20.0);
});

it('ignores an ordinary link', function (): void {
    $analysis = new SpamAnalysis(
        'a@example.com',
        'Amy',
        'My portfolio is at https://example.com/work if useful.',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new CloakedLinkRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
