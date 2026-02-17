<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard;

use Illuminate\Support\ServiceProvider;

class SpamGuardServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/spam-guard.php', 'spam-guard');

        $this->app->singleton('spam-guard', fn (): SpamGuard => new SpamGuard);
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/spam-guard.php' => config_path('spam-guard.php'),
            ], 'spam-guard-config');

            $this->publishesMigrations([
                __DIR__.'/../database/migrations' => database_path('migrations'),
            ]);
        }
    }
}
