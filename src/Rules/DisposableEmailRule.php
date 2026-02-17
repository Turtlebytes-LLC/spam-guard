<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class DisposableEmailRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $domain = $this->extractDomain($analysis->getEmail());

        if (!$domain) {
            return;
        }

        $disposableDomains = config('spam-guard.disposable_domains', []);

        if (in_array($domain, $disposableDomains, true)) {
            $analysis->addScore(40, "Disposable email domain: {$domain}");
        }
    }

    protected function extractDomain(string $email): ?string
    {
        $parts = explode('@', strtolower($email));

        return count($parts) === 2 ? $parts[1] : null;
    }
}
