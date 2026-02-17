<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\SpamAnalysis;

it('accumulates score and reasons', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John', 'Hello world', null, null, [], 70, 40, 100);

    $analysis->addScore(25, 'Keyword hit');
    $analysis->addScore(10, 'Short message');

    expect($analysis->getScore())->toBe(35.0)
        ->and($analysis->getReasons())->toHaveCount(2)
        ->and($analysis->isSpam())->toBeFalse()
        ->and($analysis->isSuspect())->toBeFalse();
});

it('respects thresholds and summary output', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John', 'Hello world', null, null, [], 70, 40, 100);

    $analysis->addScore(50, 'Many spam signals');

    expect($analysis->isSpam())->toBeFalse()
        ->and($analysis->isSuspect())->toBeTrue()
        ->and($analysis->getSummary())->toContain('SUSPECT');

    $analysis->addScore(30, 'Extra signals');

    expect($analysis->isSpam())->toBeTrue()
        ->and($analysis->getSummary())->toContain('SPAM');
});

it('caps score at configured scale', function (): void {
    $analysis = new SpamAnalysis('john@example.com', 'John', 'Hello world', null, null, [], 70, 40, 100);

    $analysis->addScore(90, 'Huge signal');
    $analysis->addScore(50, 'Overflow signal');

    expect($analysis->getScore())->toBe(100.0);
});
