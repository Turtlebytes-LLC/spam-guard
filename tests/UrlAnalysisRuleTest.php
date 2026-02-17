<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\UrlAnalysisRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for shortener and multiple urls', function (): void {
    $analysis = new SpamAnalysis(
        'john@example.com',
        'John',
        'See http://bit.ly/x and https://example.com and https://another.com for details.',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new UrlAnalysisRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(40.0);
});

it('does not add score when no urls are present', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John', 'Hello there', null, null, [], 70, 40, 100);

    (new UrlAnalysisRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
