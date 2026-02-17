<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \TurtleBytes\SpamGuard\SpamGuard    make()
 * @method static \TurtleBytes\SpamGuard\SpamGuard    addRule(\TurtleBytes\SpamGuard\Contracts\Rule $rule)
 * @method static \TurtleBytes\SpamGuard\SpamGuard    removeRule(string $ruleClass)
 * @method static \TurtleBytes\SpamGuard\SpamGuard    setRules(array $rules)
 * @method static array                               getRules()
 * @method static \TurtleBytes\SpamGuard\SpamAnalysis check(array $data)
 *
 * @see \TurtleBytes\SpamGuard\SpamGuard
 */
class SpamGuard extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'spam-guard';
    }
}
