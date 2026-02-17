<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\NameEmailMismatchRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

it('adds score when generic email does not match sender name', function (): void {
    $analysis = new SpamAnalysis('sales@agency.com', 'John Smith', 'Hello', null, null, [], 70, 40, 100);

    (new NameEmailMismatchRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(7.5);
});

it('does not add score when name appears in email', function (): void {
    $analysis = new SpamAnalysis('john.smith@agency.com', 'John Smith', 'Hello', null, null, [], 70, 40, 100);

    (new NameEmailMismatchRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
