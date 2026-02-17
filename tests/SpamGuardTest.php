<?php

declare(strict_types=1);

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\Rules\DisposableEmailRule;
use TurtleBytes\SpamGuard\Rules\NameAnalysisRule;
use TurtleBytes\SpamGuard\SpamAnalysis;
use TurtleBytes\SpamGuard\SpamGuard;

it('detects clean and spammy inputs through default pipeline', function (): void {
    $guard = SpamGuard::make();

    $clean = $guard->check([
        'email'   => 'john.smith@gmail.com',
        'name'    => 'John Smith',
        'message' => 'I would like to ask about your services.',
        'subject' => 'Question',
    ]);

    $spam = $guard->check([
        'email'   => 'seo9999@mailinator.com',
        'name'    => 'WWW SPAM',
        'message' => 'Buy now! click here! backlink and seo services http://bit.ly/x',
        'subject' => 'Link exchange',
    ]);

    expect($clean->isSuspect())->toBeFalse()
        ->and($spam->isSpam())->toBeTrue();
});

it('supports custom rule addition and removal', function (): void {
    $guard = SpamGuard::make()
        ->removeRule(DisposableEmailRule::class)
        ->addRule(new class implements Rule
        {
            public function analyze(SpamAnalysis $analysis): void
            {
                $analysis->addScore(33, 'Custom signal');
            }
        });

    $analysis = $guard->check([
        'email'   => 'someone@mailinator.com',
        'name'    => 'John Doe',
        'message' => 'Regular message',
    ]);

    expect($analysis->getScore())->toBe(33.0)
        ->and($analysis->getSummary())->toContain('Custom signal');
});

it('loads configured rules in order', function (): void {
    config()->set('spam-guard.rules', [NameAnalysisRule::class]);

    $guard = SpamGuard::make();
    $analysis = $guard->check([
        'email'   => 'john@example.com',
        'name'    => 'AAAAA',
        'message' => 'Normal message with enough content',
    ]);

    expect($guard->getRules())->toHaveCount(1)
        ->and($analysis->getScore())->toBe(30.0)
        ->and($analysis->getReasons())->toHaveCount(2);
});

it('facade check returns analysis instance', function (): void {
    $analysis = TurtleBytes\SpamGuard\Facades\SpamGuard::check([
        'email'   => 'john@example.com',
        'name'    => 'John',
        'message' => 'This is normal enough',
    ]);

    expect($analysis)->toBeInstanceOf(SpamAnalysis::class);
});
