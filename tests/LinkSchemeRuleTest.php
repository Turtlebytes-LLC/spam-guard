<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\LinkSchemeRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function schemeAnalysis(string $message, ?string $subject = null): SpamAnalysis
{
    return new SpamAnalysis('a@example.com', 'Amy', $message, $subject, null, [], 70, 40, 100);
}

it('scores a reciprocal link exchange pitch', function (): void {
    $analysis = schemeAnalysis(
        'I can feature your site on 5 local business sites with solid authority (DR30+). '
        .'In exchange I would be looking for links to 5 of my client sites - mutually beneficial.'
    );

    (new LinkSchemeRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(30.0);
});

it('scores directory-listing bait', function (): void {
    $analysis = schemeAnalysis('Your profile is an unclaimed listing. Claim your spot in seconds.');

    (new LinkSchemeRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(15.0);
});

it('leaves a genuine enquiry alone', function (): void {
    $analysis = schemeAnalysis('I need a technical audit and takeover of an existing application.', 'System building');

    (new LinkSchemeRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
