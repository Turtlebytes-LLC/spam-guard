<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Rules\AuthorWebsiteRule;
use TurtleBytes\SpamGuard\Rules\ContentPatternRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

function contentAnalysis(string $message, string $name = 'Amy', string $email = 'amy@example.com', array $meta = []): SpamAnalysis
{
    return new SpamAnalysis($email, $name, $message, null, null, $meta, 30, 15, 100);
}

it('scores injected anchor tags', function (): void {
    $analysis = contentAnalysis('Nice write-up <a href="https://spam.example">click</a>');

    (new ContentPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(20.0);
});

it('scores generic praise wrapped around a link', function (): void {
    $analysis = contentAnalysis('Great post! I found this useful too https://spam.example/x');

    (new ContentPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(17.5);
});

it('scores an author name that is really a domain', function (): void {
    $analysis = contentAnalysis('Thanks for sharing.', 'cheapmeds.com');

    (new ContentPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(20.0);
});

it('leaves an ordinary comment alone', function (): void {
    $analysis = contentAnalysis('This helped me debug a session issue, thanks for writing it up.', 'Ken');

    (new ContentPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});

it('scores a shortener in the website field', function (): void {
    $analysis = contentAnalysis('Nice site', 'Amy', 'amy@example.com', ['website' => 'https://bit.ly/xyz']);

    (new AuthorWebsiteRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(15.0);
});

it('scores a suspicious tld in the website field', function (): void {
    $analysis = contentAnalysis('Nice site', 'Amy', 'amy@example.com', ['website' => 'http://deals.xyz']);

    (new AuthorWebsiteRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(12.5);
});

it('is a no-op when no website is supplied', function (): void {
    $analysis = contentAnalysis('Nice site');

    (new AuthorWebsiteRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});
