<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

/**
 * Bulk-mail tells. Someone filling in a form by hand never ships an
 * unsubscribe footer or a merge tag they forgot to render.
 */
class BulkMailMarkerRule implements Rule
{
    protected const OPT_OUT = '/\b(?:'
        .'unsubscribe|opt[-\s]?out|delist'
        .'|(?:reply|respond)\s+(?:with\s+)?stop'
        .'|(?:wish|prefer|choose|decide|want)(?:\s+\w+){0,3}\s+(?:not\s+to|to\s+stop)\s+(?:get|receive|getting|receiving)'
        .'|do\s+not\s+wish\s+to\s+receive'
        .'|(?:future|further|subsequent|additional)\s+(?:emails?|communications?|correspondence|messages?)'
        .')\b/i';

    protected const MERGE_TAG = '/\{\{?[^{}]*\|[^{}]*\}|%%\w+%%|\[(?:FIRST|LAST)?\s?NAME\]/i';

    // "brnd .li/delist" - a space jammed in to dodge URL matching.
    protected const OBFUSCATED_DOMAIN = '/\b[a-z0-9][-a-z0-9]{1,}\s+\.\s*(?:li|ly|com|net|org|io|co)\b/i';

    public function analyze(SpamAnalysis $analysis): void
    {
        $text = trim($analysis->getMessage().' '.($analysis->getSubject() ?? ''));

        if ($text === '') {
            return;
        }

        if (preg_match(self::OPT_OUT, $text) === 1) {
            $analysis->addScore(22.5, 'Contains unsubscribe/opt-out footer (bulk mail)');
        }

        if (preg_match(self::MERGE_TAG, $text) === 1) {
            $analysis->addScore(25, 'Unrendered mail-merge tag or spintax');
        }

        if (preg_match(self::OBFUSCATED_DOMAIN, $text) === 1) {
            $analysis->addScore(17.5, 'Obfuscated domain (space inserted before TLD)');
        }
    }
}
