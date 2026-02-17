<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\NameAnalysisRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for suspicious name patterns', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'AAAAA', 'Hello there', null, null, [], 70, 40, 100);

    (new NameAnalysisRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(30.0);
});

it('does not add score for normal names', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John Smith', 'Hello there', null, null, [], 70, 40, 100);

    (new NameAnalysisRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
