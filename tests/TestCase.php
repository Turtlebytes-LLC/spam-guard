<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard\Tests;

use Orchestra\Testbench\TestCase as BaseTestCase;
use TurtleBytes\SpamGuard\SpamGuardServiceProvider;

abstract class TestCase extends BaseTestCase
{
    protected function getPackageProviders($app): array
    {
        return [SpamGuardServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return [
            'SpamGuard' => \TurtleBytes\SpamGuard\Facades\SpamGuard::class,
        ];
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
    }

    protected function getEnvironmentSetUp($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver'   => 'sqlite',
            'database' => ':memory:',
            'prefix'   => '',
        ]);
    }
}
