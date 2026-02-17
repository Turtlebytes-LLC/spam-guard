<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\DisposableEmailRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score for disposable email domain', function (): void {
    $analysis = new SpamAnalysis('test@mailinator.com', 'John', 'Hello', null, null, [], 70, 40, 100);

    (new DisposableEmailRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(40.0)
        ->and($analysis->getSummary())->toContain('Disposable email domain');
});

it('does not add score for regular email domain', function (): void {
    $analysis = new SpamAnalysis('test@gmail.com', 'John', 'Hello', null, null, [], 70, 40, 100);

    (new DisposableEmailRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
