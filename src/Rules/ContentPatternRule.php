<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Structural tells that show up in drive-by comment spam: injected anchor tags,
 * an author name that is really a domain, generic praise wrapped around a link.
 * Harmless on contact-form input, where these shapes are just as unwelcome.
 */
class ContentPatternRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $content = $analysis->getMessage();
        $name = $analysis->getName();

        if ($content === '' && $name === '') {
            return;
        }

        $this->checkContent($analysis, $content);
        $this->checkAuthorName($analysis, $name);
        $this->checkSenderEmail($analysis, $analysis->getEmail());
    }

    protected function checkContent(SpamAnalysis $analysis, string $content): void
    {
        if ($content === '') {
            return;
        }

        // Bots inject anchor tags; a form user has no reason to.
        if (preg_match('/<\s*a\s+href\s*=/i', $content) === 1) {
            $analysis->addScore(20, 'Contains HTML link tags (bot behavior)');
        }

        if (preg_match('/great (post|article|blog|content|write)/i', $content) === 1
            && preg_match('#https?://#i', $content) === 1) {
            $analysis->addScore(17.5, 'Generic praise + URL (classic comment spam)');
        }

        if (preg_match('/(?:check out|visit|see) my (site|website|blog|page)/i', $content) === 1) {
            $analysis->addScore(15, 'Self-promotion pattern detected');
        }

        // Spammers drop the protocol to dodge URL matching.
        $bareDomain = '/(?<!\S)(?:www\.)?[a-z0-9][-a-z0-9]*\.(?:com|net|org|io|site|store|studio)\b/i';
        if (preg_match_all($bareDomain, $content, $matches) > 0) {
            $analysis->addScore(7.5, 'Contains bare domain URL(s): '.implode(', ', array_slice($matches[0], 0, 3)));
        }

        if (preg_match('/\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b/', $content) === 1) {
            $analysis->addScore(12.5, 'Contains phone number');
        }

        if (preg_match('/(?:reach|contact|email) me (?:at|on)/i', $content) === 1) {
            $analysis->addScore(10, 'Solicitation pattern: "reach/contact me at"');
        }

        if (preg_match('/sweepstakes|giveaway|you (?:can )?win|brand.?new iphone|free iphone/i', $content) === 1) {
            $analysis->addScore(20, 'Sweepstakes/giveaway scam pattern');
        }

        if (preg_match('/\d+%.*profit|profit.*\d+%|arbitrage|high.?margin/i', $content) === 1) {
            $analysis->addScore(17.5, 'Profit/arbitrage pitch pattern');
        }

        if (preg_match('/free (?:tool|way|method).*(?:promot|expos|list|submit)/i', $content) === 1
            || preg_match('/(?:promot|expos|list|submit).*free (?:tool|way|method)/i', $content) === 1) {
            $analysis->addScore(15, 'Free tool/promotion pitch');
        }
    }

    protected function checkAuthorName(SpamAnalysis $analysis, string $name): void
    {
        if ($name === '') {
            return;
        }

        if (preg_match('/^(best|cheap|buy|free|top|online|casino|forex|crypto)\s/i', $name) === 1) {
            $analysis->addScore(17.5, 'Author name looks like a keyword/brand');
        }

        if (preg_match('#^https?://#i', $name) === 1 || preg_match('/\.(com|net|org|io)$/i', $name) === 1) {
            $analysis->addScore(20, 'Author name is a URL or domain');
        }
    }

    protected function checkSenderEmail(SpamAnalysis $analysis, string $email): void
    {
        if ($email !== '' && preg_match('/@[^@]+\.(site|store|studio|buzz|top|xyz|icu|monster)\b/i', $email) === 1) {
            $analysis->addScore(12.5, 'Suspicious email TLD');
        }
    }
}
