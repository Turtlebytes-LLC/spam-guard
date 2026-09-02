<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\BulkMailMarkerRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function bulkAnalysis(string $message, ?string $subject = null): SpamAnalysis
{
    return new SpamAnalysis('a@example.com', 'Amy', $message, $subject, null, [], 70, 40, 100);
}

it('scores an unsubscribe footer', function (): void {
    $analysis = bulkAnalysis('Great tool. If you do not wish to receive further emails from us, opt-out here.');

    (new BulkMailMarkerRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(22.5);
});

it('scores an unrendered spintax subject', function (): void {
    $analysis = bulkAnalysis('Interested in a partnership?', '{{Hi|Hello} example.com team,');

    (new BulkMailMarkerRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(25.0);
});

it('scores a domain obfuscated with a space before the tld', function (): void {
    $analysis = bulkAnalysis('To stop these, fill the form at brnd .li/delist with your domain.');

    (new BulkMailMarkerRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThan(0.0);
});

it('leaves a genuine enquiry alone', function (): void {
    $analysis = bulkAnalysis(
        'I have an existing web application built by another developer and need a technical audit and project takeover.',
        'System building'
    );

    (new BulkMailMarkerRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
