<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class NameEmailMismatchRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $name = strtolower(trim($analysis->getName()));
        $email = strtolower(trim($analysis->getEmail()));

        if ($name === '' || $email === '') {
            return;
        }

        $nameParts = array_filter(explode(' ', $name));
        $emailLocal = explode('@', $email)[0] ?? '';

        $nameInEmail = false;
        foreach ($nameParts as $part) {
            if (strlen($part) > 2 && str_contains($emailLocal, $part)) {
                $nameInEmail = true;

                break;
            }
        }

        if (!$nameInEmail && preg_match('/^(info|contact|sales|support|hello|hi|team|admin)/i', $emailLocal) === 1) {
            $analysis->addScore(7.5, "Generic email doesn't match sender name");
        }
    }
}
