<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\EmailPatternRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for suspicious outreach email patterns', function (): void {
    $analysis = new SpamAnalysis(
        'outreachseo56@professionalseocleanup.com',
        'John',
        'Hello there',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new EmailPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(40.0);
});

it('does not add score for typical personal email', function (): void {
    $analysis = new SpamAnalysis('john.doe@gmail.com', 'John', 'Hello there', null, null, [], 70, 40, 100);

    (new EmailPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
