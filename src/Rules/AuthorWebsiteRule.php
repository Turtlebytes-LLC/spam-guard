<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Checks the optional "website" field that comment forms usually carry.
 * Reads metadata['website']; a no-op when the field is absent.
 */
class AuthorWebsiteRule implements Rule
{
    protected const SUSPICIOUS_TLD = '/\.(ru|cn|tk|ml|ga|cf|pw|buzz|top|xyz|icu|monster)$/i';

    public function analyze(SpamAnalysis $analysis): void
    {
        $website = trim((string) ($analysis->getMetadata()['website'] ?? ''));

        if ($website === '') {
            return;
        }

        if (preg_match(self::SUSPICIOUS_TLD, $website) === 1) {
            $analysis->addScore(12.5, 'Suspicious TLD in website field');
        }

        foreach (config('spam-guard.suspicious_url_domains', []) as $domain) {
            if (is_string($domain) && stripos($website, $domain) !== false) {
                $analysis->addScore(15, "URL shortener in website field: {$domain}");

                return;
            }
        }
    }
}
