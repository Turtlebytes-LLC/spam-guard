<?php

declare(strict_types=1);

namespace TurtleBytes\SpamGuard;

class SpamAnalysis
{
    protected float $score = 0.0;

    protected array $reasons = [];

    public function __construct(
        protected string $email,
        protected string $name,
        protected string $message,
        protected ?string $subject,
        protected ?string $ipAddress,
        protected array $metadata,
        protected float $thresholdSpam,
        protected float $thresholdSuspect,
        protected float $scale
    ) {}

    public function addScore(float $points, string $reason): void
    {
        if ($points <= 0) {
            return;
        }

        $remaining = max(0, $this->scale - $this->score);
        $appliedPoints = min($points, $remaining);

        if ($appliedPoints <= 0) {
            return;
        }

        $this->score += $appliedPoints;
        $this->reasons[] = sprintf('[+%.1f] %s', $appliedPoints, $reason);
    }

    public function getScore(): float
    {
        return round($this->score, 1);
    }

    public function getReasons(): array
    {
        return $this->reasons;
    }

    public function isSpam(): bool
    {
        return $this->getScore() >= $this->thresholdSpam;
    }

    public function isSuspect(): bool
    {
        return $this->getScore() >= $this->thresholdSuspect;
    }

    public function getSummary(): string
    {
        $status = $this->isSpam() ? 'SPAM' : ($this->isSuspect() ? 'SUSPECT' : 'HAM');

        return sprintf(
            '[%s] Score: %.1f/%.1f (spam >= %.1f, suspect >= %.1f) - %s',
            $status,
            $this->getScore(),
            $this->scale,
            $this->thresholdSpam,
            $this->thresholdSuspect,
            implode('; ', $this->reasons) ?: 'No spam signals detected'
        );
    }

    public function getEmail(): string
    {
        return $this->email;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getMessage(): string
    {
        return $this->message;
    }

    public function getSubject(): ?string
    {
        return $this->subject;
    }

    public function getIpAddress(): ?string
    {
        return $this->ipAddress;
    }

    public function getMetadata(): array
    {
        return $this->metadata;
    }
}
