<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\MessageLengthRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for very short message', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John', 'Hi', null, null, [], 70, 40, 100);

    (new MessageLengthRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(10.0);
});

it('adds score for excessive caps and formatting spam patterns', function (): void {
    $message = str_repeat("- BUY NOW\n", 7).'THIS IS A VERY LOUD MARKETING MESSAGE '.str_repeat('A', 60);
    $analysis = new SpamAnalysis('john@example.com', 'John', $message, null, null, [], 70, 40, 100);

    (new MessageLengthRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(20.0);
});

it('does not add score for normal message length and casing', function (): void {
    $analysis = new SpamAnalysis(
        'john@example.com',
        'John',
        'I wanted to ask if weekend appointments are available for new students.',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new MessageLengthRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
