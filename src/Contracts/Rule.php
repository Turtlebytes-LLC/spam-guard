<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Contracts;

use TurtleBytes\SpamGuard\SpamAnalysis;

interface Rule
{
    public function analyze(SpamAnalysis $analysis): void;
}
