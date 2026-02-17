<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\RefreshDatabase;
use TurtleBytes\SpamGuard\Models\SpamPattern;
use TurtleBytes\SpamGuard\Rules\LearnedPatternRule;
use TurtleBytes\SpamGuard\SpamAnalysis;

uses(RefreshDatabase::class);

it('adds score for learned email domain and phrase patterns', function (): void {
    config()->set('spam-guard.learned_patterns.enabled', true);

    SpamPattern::learn('email_domain', 'spamdomain.test', 20);
    SpamPattern::learn('phrase', 'sponsored backlink', 10);

    $analysis = new SpamAnalysis(
        'outreach@spamdomain.test',
        'John',
        'We can provide a sponsored backlink quickly.',
        null,
        null,
        [],
        70,
        40,
        100
    );

    (new LearnedPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBeGreaterThanOrEqual(30.0);
});

it('does not add score when learned patterns are disabled', function (): void {
    config()->set('spam-guard.learned_patterns.enabled', false);

    SpamPattern::learn('email_domain', 'spamdomain.test', 20);

    $analysis = new SpamAnalysis('outreach@spamdomain.test', 'John', 'hello', null, null, [], 70, 40, 100);

    (new LearnedPatternRule)->analyze($analysis);

    expect($analysis->getScore())->toBe(0.0);
});

it('increments hit count when learning existing pattern', function (): void {
    SpamPattern::learn('ip_address', '1.2.3.4', 15);
    SpamPattern::learn('ip_address', '1.2.3.4', 15);

    $pattern = SpamPattern::query()
        ->where('type', 'ip_address')
        ->where('pattern', '1.2.3.4')
        ->first();

    expect($pattern)->not()->toBeNull()
        ->and($pattern?->hit_count)->toBe(2);
});
