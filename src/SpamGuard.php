<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard;

use Illuminate\Contracts\Container\Container;
use TurtleBytes\SpamGuard\Contracts\Rule;

class SpamGuard
{
    protected array $rules = [];

    public function __construct(?array $rules = null)
    {
        $configuredRules = $rules ?? config('spam-guard.rules', []);

        foreach ($configuredRules as $ruleClass) {
            $this->rules[] = $this->resolveRule($ruleClass);
        }
    }

    public static function make(): static
    {
        return new static;
    }

    public function addRule(Rule $rule): static
    {
        $this->rules[] = $rule;

        return $this;
    }

    public function removeRule(string $ruleClass): static
    {
        $this->rules = array_values(array_filter(
            $this->rules,
            fn (Rule $rule): bool => !$rule instanceof $ruleClass
        ));

        return $this;
    }

    public function check(array $data): SpamAnalysis
    {
        $analysis = new SpamAnalysis(
            email: (string) ($data['email'] ?? ''),
            name: (string) ($data['name'] ?? ''),
            message: (string) ($data['message'] ?? ''),
            subject: isset($data['subject']) ? (string) $data['subject'] : null,
            ipAddress: isset($data['ip_address']) ? (string) $data['ip_address'] : null,
            metadata: is_array($data['metadata'] ?? null) ? $data['metadata'] : [],
            thresholdSpam: (float) config('spam-guard.threshold_spam', 70),
            thresholdSuspect: (float) config('spam-guard.threshold_suspect', 40),
            scale: (float) config('spam-guard.scale', 100),
        );

        foreach ($this->rules as $rule) {
            $rule->analyze($analysis);
        }

        return $analysis;
    }

    public function setRules(array $rules): static
    {
        $this->rules = [];

        foreach ($rules as $rule) {
            $this->rules[] = $rule instanceof Rule ? $rule : $this->resolveRule($rule);
        }

        return $this;
    }

    public function getRules(): array
    {
        return $this->rules;
    }

    protected function resolveRule(string $ruleClass): Rule
    {
        $container = $this->container();

        $rule = $container ? $container->make($ruleClass) : new $ruleClass;

        if (!$rule instanceof Rule) {
            throw new \InvalidArgumentException(sprintf('Rule [%s] must implement %s.', $ruleClass, Rule::class));
        }

        return $rule;
    }

    protected function container(): ?Container
    {
        return class_exists(\Illuminate\Container\Container::class)
            ? \Illuminate\Container\Container::getInstance()
            : null;
    }
}
