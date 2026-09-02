<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Advance-fee ("419") fraud: inheritance, dying benefactor, hard-loan offers.
 */
class AdvanceFeeFraudRule implements Rule
{
    protected const PATTERNS = [
        'Advance-fee salutation' => '/\bdear\s+(?:beloved|friend|sir\/madam)\b/i',
        'Dying-benefactor narrative' => '/\bbattling\s+cancer|terminally\s+ill|my\s+condition\s+has\s+(?:continued\s+to\s+)?deteriorat/i',
        'Next-of-kin pattern' => '/\bnext\s+of\s+kin\b/i',
        'Hard-loan funding pitch' => '/\bhard[-\s]?loan\b|\bmoratorium\b|\bgrace\s+period\b/i',
        'Charitable-trust bait' => '/\bhumanitarian\s+project\b|\btrustworthy\s+individual\b|\breliable\s+confidant\b/i',
        'Very large dollar figure' => '/\$\s?\d{1,3}(?:,\d{3}){2,}/',
    ];

    public function analyze(SpamAnalysis $analysis): void
    {
        $message = $analysis->getMessage();

        if ($message === '') {
            return;
        }

        foreach (self::PATTERNS as $label => $pattern) {
            if (preg_match($pattern, $message) === 1) {
                $analysis->addScore(22.5, "Advance-fee fraud pattern: {$label}");
            }
        }
    }
}
