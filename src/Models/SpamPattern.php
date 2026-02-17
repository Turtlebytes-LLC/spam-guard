<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

class SpamPattern extends Model
{
    protected $guarded = [];

    public function getTable(): string
    {
        return (string) config('spam-guard.learned_patterns.table', 'spam_patterns');
    }

    protected function casts(): array
    {
        return [
            'is_whitelist' => 'boolean',
        ];
    }

    public function scopeOfType(Builder $query, string $type): Builder
    {
        return $query->where('type', $type);
    }

    public function scopeBlacklist(Builder $query): Builder
    {
        return $query->where('is_whitelist', false);
    }

    public function scopeWhitelist(Builder $query): Builder
    {
        return $query->where('is_whitelist', true);
    }

    public static function learn(string $type, string $pattern, int $weight = 25): self
    {
        $existing = self::query()
            ->where('type', $type)
            ->where('pattern', $pattern)
            ->first();

        if ($existing) {
            $existing->increment('hit_count');

            return $existing->refresh();
        }

        return self::query()->create([
            'type'      => $type,
            'pattern'   => $pattern,
            'weight'    => $weight,
            'hit_count' => 1,
        ]);
    }
}
