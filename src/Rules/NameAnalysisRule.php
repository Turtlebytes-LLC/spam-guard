<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Rules;

use TurtleBytes\SpamGuard\Contracts\Rule;
use TurtleBytes\SpamGuard\SpamAnalysis;

class NameAnalysisRule implements Rule
{
    public function analyze(SpamAnalysis $analysis): void
    {
        $name = trim($analysis->getName());

        if ($name === '') {
            return;
        }

        if (preg_match('/^[a-z]+$/i', $name) === 1 && strlen($name) <= 3) {
            $analysis->addScore(15, 'Very short name pattern');
        }

        if (strtoupper($name) === $name && strlen($name) > 3) {
            $analysis->addScore(10, 'Name is all caps');
        }

        if (preg_match('/[<>{}|\\\\]/', $name) === 1) {
            $analysis->addScore(30, 'Name contains suspicious markup characters');
        }

        if (preg_match('/(https?:\/\/|www\.)/i', $name) === 1) {
            $analysis->addScore(40, 'Name contains URL');
        }

        if (preg_match('/(.)\1{3,}/', $name) === 1) {
            $analysis->addScore(20, 'Name has excessive character repetition');
        }
    }
}
