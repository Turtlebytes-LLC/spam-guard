<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Reciprocal link, directory-listing and "collaboration" outreach.
 */
class LinkSchemeRule implements Rule
{
    protected const PATTERNS = [
        'Reciprocal-exchange framing' => '/\bin\s+exchange\b|\bmutually\s+beneficial\b|\breciprocal\b/i',
        'Link/collab placement offer' => '/\blink\s+opportunit|\bcontent\s+collaboration\b|\bestablished\s+websites?\s+available\b/i',
        'Cites domain authority metrics' => '/\bDR\s?\d{2,}\b|\bdomain\s+authority\b|\bDA\s?\d{2,}\b/i',
        'Directory-listing bait' => '/\bclaim\s+(?:your|the)\s+(?:spot|listing)\b|\bunclaimed\s+listing\b/i',
        'Classified-blast pitch' => '/\bclassified\s+(?:sites?|boards?|ads?)\b/i',
    ];

    public function analyze(SpamAnalysis $analysis): void
    {
        $text = trim($analysis->getMessage().' '.($analysis->getSubject() ?? ''));

        if ($text === '') {
            return;
        }

        foreach (self::PATTERNS as $label => $pattern) {
            if (preg_match($pattern, $text) === 1) {
                $analysis->addScore(15, "Link scheme pattern: {$label}");
            }
        }
    }
}
