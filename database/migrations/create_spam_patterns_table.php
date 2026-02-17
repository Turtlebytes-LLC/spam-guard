<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create(config('spam-guard.learned_patterns.table', 'spam_patterns'), function (Blueprint $table): void {
            $table->id();
            $table->string('type');
            $table->string('pattern');
            $table->integer('weight')->default(25);
            $table->integer('hit_count')->default(1);
            $table->boolean('is_whitelist')->default(false);
            $table->timestamps();

            $table->index(['type', 'pattern']);
            $table->unique(['type', 'pattern']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(config('spam-guard.learned_patterns.table', 'spam_patterns'));
    }
};
