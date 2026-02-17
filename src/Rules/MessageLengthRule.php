<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class MessageLengthRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $message = $analysis->getMessage();
        $length = strlen($message);

        if ($length < 15) {
            $analysis->addScore(10, 'Message is very short');
        }

        if ($length > 2000) {
            $analysis->addScore(8, "Very long message ({$length} chars)");
        }

        $lineBreaks = substr_count($message, "\n");
        if ($lineBreaks > 15) {
            $analysis->addScore(5, "Excessive line breaks ({$lineBreaks})");
        }

        preg_match_all('/[>]\s+|[\-\*]\s+[A-Z]/m', $message, $bullets);
        if (count($bullets[0] ?? []) > 5) {
            $analysis->addScore(5, 'Contains bullet list pattern');
        }

        $upperCaseCount = preg_match_all('/[A-Z]/', $message);
        if ($upperCaseCount > ($length * 0.5) && $length > 20) {
            $analysis->addScore(15, 'Message contains excessive uppercase text');
        }
    }
}
