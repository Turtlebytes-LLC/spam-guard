<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class EmailPatternRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $email = strtolower($analysis->getEmail());
        $localPart = explode('@', $email)[0] ?? '';

        foreach (['monkeydigital.co', 'professionalseocleanup.com'] as $domain) {
            if (str_contains($email, $domain)) {
                $analysis->addScore(25, "Known spam sender domain: {$domain}");
            }
        }

        if (preg_match('/outreach.*seo/i', $email) === 1) {
            $analysis->addScore(15, 'Suspicious email pattern (outreach+seo)');
        }

        if (preg_match('/^(bpo|dataentry|bizassistance|creativeteam|yourassistant)/i', $localPart) === 1) {
            $analysis->addScore(12.5, 'Generic service email pattern');
        }

        if (preg_match('/^[a-z]+\d{2,}@/i', $email) === 1) {
            $analysis->addScore(7.5, 'Email has numbered suffix pattern');
        }

        if (preg_match('/\d{4,}/', $email) === 1) {
            $analysis->addScore(10, 'Email contains long number sequence');
        }

        if (str_contains($email, '+')) {
            $analysis->addScore(5, 'Email contains plus alias');
        }

        if (strlen($localPart) > 30) {
            $analysis->addScore(10, 'Email local part is unusually long');
        }

        if (preg_match('/^[a-z]{1,3}\d+@/i', $email) === 1) {
            $analysis->addScore(15, 'Email matches short letters + number pattern');
        }
    }
}
