<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\Models\SpamPattern;
use TurtleBytes\SpamGuard\SpamAnalysis;

class LearnedPatternRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        if (!config('spam-guard.learned_patterns.enabled', false)) {
            return;
        }

        try {
            $this->applyDomainScore($analysis);
            $this->applyIpScore($analysis);
            $this->applyPhraseScores($analysis);
        } catch (\Throwable) {
            return;
        }
    }

    protected function applyDomainScore(SpamAnalysis $analysis): void
    {
        $domain = $this->extractDomain($analysis->getEmail());

        if (!$domain) {
            return;
        }

        $pattern = SpamPattern::query()
            ->blacklist()
            ->ofType('email_domain')
            ->where('pattern', $domain)
            ->first();

        if ($pattern) {
            $analysis->addScore(min((float) ($pattern->weight * $pattern->hit_count), 50.0), "Learned spam email domain: {$domain}");
        }
    }

    protected function applyIpScore(SpamAnalysis $analysis): void
    {
        $ipAddress = $analysis->getIpAddress();

        if (!$ipAddress) {
            return;
        }

        $pattern = SpamPattern::query()
            ->blacklist()
            ->ofType('ip_address')
            ->where('pattern', $ipAddress)
            ->first();

        if ($pattern) {
            $analysis->addScore(min((float) ($pattern->weight * $pattern->hit_count), 40.0), "Learned spam IP address: {$ipAddress}");
        }
    }

    protected function applyPhraseScores(SpamAnalysis $analysis): void
    {
        $message = strtolower($analysis->getMessage());

        if ($message === '') {
            return;
        }

        $patterns = SpamPattern::query()
            ->blacklist()
            ->ofType('phrase')
            ->get();

        foreach ($patterns as $pattern) {
            if (str_contains($message, strtolower($pattern->pattern))) {
                $analysis->addScore(min((float) ($pattern->weight * $pattern->hit_count), 30.0), "Learned spam phrase: {$pattern->pattern}");
            }
        }
    }

    protected function extractDomain(string $email): ?string
    {
        $parts = explode('@', strtolower($email));

        return count($parts) === 2 ? $parts[1] : null;
    }
}
