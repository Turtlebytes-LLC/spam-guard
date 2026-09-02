<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Cold-sales shape: canned opener, a pitch, then a call to action. Each signal
 * is weak alone, which is why they score low and stack.
 */
class ColdOutreachRule implements Rule
{
    protected const PATTERNS = [
        'Canned outreach opener' => '/\b(?:came across|stumbled (?:on|across|upon)|just visited|was (?:just )?(?:browsing|checking out|looking (?:over|around|at)))\b/i',
        'Sales call-to-action' => '/\b(?:repl(?:y|ying) (?:with )?["\']?yes|let me know if (?:you\'?re|this) (?:interested|of interest)|would you be open to|are you looking for any help|want me to send|happy to share (?:more |some )?(?:details|examples)|can i send)\b/i',
        'Unsolicited price quote' => '/\b(?:for just|only)\s*(?:us)?\$\s?\d|\$\d[\d,.]*\s*\(usd\)|\b\d+[-\s]day trial\b/i',
        'Review-generation pitch' => '/\bgoogle (?:business )?reviews?\b|\breview (?:count|requests?|audit)\b|\bcollecting reviews\b/i',
        'Friction-removal reassurance' => '/\bno (?:cost|signup|sign-up|credit card|obligation|catches)\b|\bno cost or\b/i',
    ];

    public function analyze(SpamAnalysis $analysis): void
    {
        $text = trim($analysis->getMessage().' '.($analysis->getSubject() ?? ''));

        if ($text === '') {
            return;
        }

        foreach (self::PATTERNS as $label => $pattern) {
            if (preg_match($pattern, $text) === 1) {
                $analysis->addScore(10, "Cold-outreach pattern: {$label}");
            }
        }
    }
}
