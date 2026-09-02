<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\AdvanceFeeFraudRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function fraudAnalysis(string $message): SpamAnalysis
{
    return new SpamAnalysis('a@example.com', 'Amy', $message, null, null, [], 70, 40, 100);
}

it('scores the dying-benefactor narrative', function (): void {
    $analysis = fraudAnalysis(
        'Dear Beloved, I have been battling cancer for four years and seek a trustworthy individual '
        .'to oversee a humanitarian project valued at $25,000,000.'
    );

    (new AdvanceFeeFraudRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(70.0);
});

it('scores a hard-loan funding pitch', function (): void {
    $analysis = fraudAnalysis('We offer HARD LOAN FUNDING with a 12 month grace period and a moratorium.');

    (new AdvanceFeeFraudRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(22.5);
});

it('leaves an ordinary message alone', function (): void {
    $analysis = fraudAnalysis('Could you quote for migrating our CRM integrations to accounts we own?');

    (new AdvanceFeeFraudRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
