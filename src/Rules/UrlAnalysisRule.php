<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class UrlAnalysisRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $message = $analysis->getMessage();
        $shorteners = config('spam-guard.suspicious_url_domains', []);

        foreach ($shorteners as $domain) {
            if (is_string($domain) && stripos($message, $domain) !== false) {
                $analysis->addScore(15, "Contains URL shortener: {$domain}");
            }
        }

        preg_match_all('/https?:\/\/[^\s<>"]+/i', $message, $matches);
        $urls = $matches[0] ?? [];
        $urlCount = count($urls);

        if ($urlCount >= 3) {
            $analysis->addScore(25, "Contains {$urlCount} URLs");
        } elseif ($urlCount >= 1) {
            $analysis->addScore(10, 'Contains URL');
        }

        foreach ($urls as $url) {
            if (preg_match('/monkeydigital|professionalseocleanup|caredogbest/i', $url) === 1) {
                $analysis->addScore(20, 'Known spam domain in URL');
            }
        }
    }
}
