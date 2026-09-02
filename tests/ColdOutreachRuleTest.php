<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\ColdOutreachRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function coldAnalysis(string $message, ?string $subject = null): SpamAnalysis
{
    return new SpamAnalysis('a@example.com', 'Amy', $message, $subject, null, [], 70, 40, 100);
}

it('stacks opener, pitch and call-to-action', function (): void {
    $analysis = coldAnalysis(
        'Hi, I came across your website and noticed room to grow your Google reviews. '
        .'Get started for just $1 - no signup. Reply YES and I will send the audit over.'
    );

    (new ColdOutreachRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(40.0);
});

it('scores a single weak signal lightly', function (): void {
    $analysis = coldAnalysis('I came across your website while researching Laravel agencies.');

    (new ColdOutreachRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(10.0);
});

it('leaves a genuine enquiry alone', function (): void {
    $analysis = coldAnalysis(
        'I have an existing custom web application built by another developer. I need a technical '
        .'audit and project takeover, migrating everything to accounts owned by my company.',
        'System building'
    );

    (new ColdOutreachRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
