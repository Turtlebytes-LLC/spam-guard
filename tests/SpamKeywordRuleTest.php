<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\SpamKeywordRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for spam keywords in message and subject', function (): void {
    $analysis = new SpamAnalysis(
        'john@example.com',
        'John',
        'We provide seo services and backlink support.',
        'Link exchange available',
        null,
        [],
        70,
        40,
        100
    );

    (new SpamKeywordRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThan(0)
        ->and($analysis->getSummary())->toContain('spam keyword');
});

it('does not add score when no spam keywords are present', function (): void {
    $analysis = new SpamAnalysis(
        'john@example.com',
        'John',
        'I would like to schedule a lesson for next week.',
        'Scheduling question',
        null,
        [],
        70,
        40,
        100
    );

    (new SpamKeywordRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});

it('caps keyword rule contribution at fifty points', function (): void {
    $analysis = new SpamAnalysis(
        'john@example.com',
        'John',
        'seo backlink link exchange casino bitcoin buy now click here',
        'seo backlink link exchange',
        null,
        [],
        70,
        40,
        100
    );

    (new SpamKeywordRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(50.0);
});
