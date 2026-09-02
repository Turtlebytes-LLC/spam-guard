<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Campaign landing pages parked on free hosting. A genuine enquiry does not
 * link you to a *.workers.dev page.
 */
class CloakedLinkRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $message = strtolower($analysis->getMessage());

        if ($message === '') {
            return;
        }

        foreach (config('spam-guard.cloaking_host_suffixes', []) as $suffix) {
            if (is_string($suffix) && str_contains($message, strtolower($suffix))) {
                $analysis->addScore(20, "Link on free hosting used for cloaking: {$suffix}");

                return;
            }
        }
    }
}
