<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\SelfReferenceRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function selfRefAnalysis(string $message, ?string $subject = null): SpamAnalysis
{
    config()->set('spam-guard.site_host', 'example.com');

    return new SpamAnalysis('a@example.net', 'Amy', $message, $subject, null, [], 70, 40, 100);
}

it('scores the site domain wedged into a third-party url path', function (): void {
    $analysis = selfRefAnalysis('Claim your listing: directoryinspector.com/example.com');

    (new SelfReferenceRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(20.0);
});

it('scores the site domain merged into the subject', function (): void {
    $analysis = selfRefAnalysis('Reply YES and I will send it over.', 'Free website insights for example.com');

    (new SelfReferenceRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(15.0);
});

it('scores a scraped domain with the punctuation stripped', function (): void {
    $analysis = selfRefAnalysis('Been following Example Com for a while now.');

    (new SelfReferenceRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(15.0);
});

// A real visitor naming the site must not be punished for it.
it('ignores a plain mention in the body', function (): void {
    $analysis = selfRefAnalysis('Was just browsing example.com and loved the layout.');

    (new SelfReferenceRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});

it('does nothing when no host can be resolved', function (): void {
    config()->set('spam-guard.site_host', '');
    config()->set('app.url', '');

    $analysis = new SpamAnalysis('a@example.net', 'Amy', 'anything at all', null, null, [], 70, 40, 100);

    (new SelfReferenceRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
