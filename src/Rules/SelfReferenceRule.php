<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Mail-merge scrapers paste the recipient's own domain back at them. A real
 * visitor may well name the site, so only the machine-generated shapes score
 * hard: the domain wedged into someone else's URL path, or in the subject.
 *
 * Host resolution order: spam-guard.site_host, then app.url, then the
 * "site_host" key on the analysis metadata.
 */
class SelfReferenceRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $host = $this->siteHost($analysis);

        if ($host === '') {
            return;
        }

        $message = $analysis->getMessage();
        $subject = (string) $analysis->getSubject();
        $bare = preg_quote($host, '/');

        // "directoryinspector.com/example.com" - never written by hand.
        if (preg_match('/[a-z0-9.-]+\.[a-z]{2,}\/(?:[^\s]*\/)?'.$bare.'\b/i', $message) === 1) {
            $analysis->addScore(20, 'Site domain embedded in a third-party URL path');
        }

        // "Free website insights for example.com" - merged subject line.
        if ($subject !== '' && preg_match('/'.$bare.'/i', $subject) === 1) {
            $analysis->addScore(15, 'Site domain merged into the subject line');
        }

        // "Example Com" - scraper that stripped the punctuation.
        $spaced = preg_quote(str_replace('.', ' ', $host), '/');
        if (preg_match('/\b'.$spaced.'\b/i', $message.' '.$subject) === 1) {
            $analysis->addScore(15, 'Site domain with punctuation stripped (scraped)');
        }
    }

    protected function siteHost(SpamAnalysis $analysis): string
    {
        $configured = (string) config('spam-guard.site_host', '');

        if ($configured === '') {
            $configured = (string) ($analysis->getMetadata()['site_host'] ?? '');
        }

        if ($configured === '') {
            $configured = (string) config('app.url', '');
        }

        $host = (string) (parse_url($configured, PHP_URL_HOST) ?: $configured);

        return strtolower((string) preg_replace('/^www\./i', '', $host));
    }
}
