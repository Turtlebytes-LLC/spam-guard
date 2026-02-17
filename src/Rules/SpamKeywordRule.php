<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class SpamKeywordRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $keywords = config('spam-guard.spam_keywords', []);
        $text = strtolower(trim($analysis->getMessage().' '.($analysis->getSubject() ?? '')));

        if ($text === '') {
            return;
        }

        $ruleCap = 50.0;
        $applied = 0.0;

        foreach ($keywords as $keyword => $points) {
            if (!is_string($keyword) || !is_numeric($points)) {
                continue;
            }

            if (str_contains($text, strtolower($keyword))) {
                $remaining = $ruleCap - $applied;

                if ($remaining <= 0) {
                    break;
                }

                $toAdd = min((float) $points, $remaining);
                $analysis->addScore($toAdd, "Contains spam keyword: '{$keyword}'");
                $applied += $toAdd;
            }
        }
    }
}
