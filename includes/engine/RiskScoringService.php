<?php
namespace FraudGuard\Engine;

/**
 * Central Risk Scoring & Evidence Aggregation Service.
 * Prevents double-counting correlated indicators, respects configurable thresholds,
 * and marks insufficient evidence as 'Inconclusive' rather than inventing certainty.
 */
class RiskScoringService
{
    private array $thresholds;

    public function __construct(?array $thresholds = null)
    {
        $this->thresholds = $thresholds ?? (defined('DETECTION_RISK_THRESHOLDS') ? DETECTION_RISK_THRESHOLDS : [
            'low_max'      => 29,
            'medium_max'   => 59,
            'high_max'     => 79,
            'critical_min' => 80,
        ]);
    }

    /**
     * Build a deduplicated evidence item.
     *
     * @param string $ruleKey Unique rule identifier to avoid double-counting
     * @param string $category Fraud or technical category
     * @param string $severity Info | Low | Medium | High | Critical
     * @param string $title Concise finding title
     * @param string $detail Evidence-based explanation
     * @param int    $weight Score contribution (0-100)
     * @param string $source local_engine | community_db | virustotal | safe_browsing | gemini_ai | ocr | exif
     * @param string $indicator Matched IOC or input value
     * @param string|null $correlationGroup Optional group key; only highest weight in group is counted fully
     */
    public static function evidence(
        string $ruleKey,
        string $category,
        string $severity,
        string $title,
        string $detail,
        int $weight,
        string $source = 'local_engine',
        string $indicator = '',
        ?string $correlationGroup = null
    ): array {
        return [
            'rule_key'          => $ruleKey,
            'category'          => $category,
            'severity'          => $severity,
            'title'             => $title,
            'detail'            => $detail,
            'weight'            => max(0, min(100, $weight)),
            'source'            => $source,
            'indicator'         => $indicator,
            'correlation_group' => $correlationGroup,
        ];
    }

    /**
     * Aggregate evidence items into a normalized 0-100 risk score and classification.
     * - Deduplicates identical rule_keys.
     * - Applies diminishing contribution (25%) for secondary items in the same correlation_group.
     * - Gives known malicious threat-intel hits appropriate priority floor.
     */
    public function score(array $evidenceItems, bool $sufficientEvidence = true): array
    {
        $deduped = [];
        foreach ($evidenceItems as $item) {
            $key = $item['rule_key'] ?? md5(($item['title'] ?? '') . ($item['indicator'] ?? ''));
            if (!isset($deduped[$key]) || ($item['weight'] ?? 0) > ($deduped[$key]['weight'] ?? 0)) {
                $deduped[$key] = $item;
            }
        }

        $items = array_values($deduped);
        usort($items, fn($a, $b) => ($b['weight'] ?? 0) <=> ($a['weight'] ?? 0));

        $groupSeen = [];
        $totalScore = 0.0;
        $hasMaliciousThreatIntel = false;

        foreach ($items as $item) {
            $w = (int)($item['weight'] ?? 0);
            if ($w <= 0) {
                continue;
            }
            if (in_array($item['source'] ?? '', ['virustotal', 'safe_browsing', 'community_db'], true)
                && in_array($item['severity'] ?? '', ['High', 'Critical'], true)) {
                $hasMaliciousThreatIntel = true;
            }

            $group = $item['correlation_group'] ?? null;
            if ($group !== null && $group !== '') {
                if (isset($groupSeen[$group])) {
                    $totalScore += $w * 0.25;
                } else {
                    $groupSeen[$group] = true;
                    $totalScore += $w;
                }
            } else {
                $totalScore += $w;
            }
        }

        $finalScore = (int)round(min(100, max(0, $totalScore)));
        if ($hasMaliciousThreatIntel && $finalScore < 75) {
            $finalScore = 75;
        }

        if (!$sufficientEvidence && $finalScore === 0) {
            return [
                'risk_score'     => 0,
                'risk_level'     => 'Inconclusive',
                'classification' => 'inconclusive',
                'evidence'       => $items,
                'disclaimer'     => 'Insufficient verifiable evidence was available to assign a definitive risk score. Risk scores indicate observed technical and database indicators, not a mathematical probability of fraud.',
            ];
        }

        $riskLevel = $this->classifyScore($finalScore);
        $classification = match ($riskLevel) {
            'Critical' => 'critical_risk',
            'High'     => 'high_risk',
            'Medium'   => 'suspicious',
            default    => 'low_risk',
        };

        return [
            'risk_score'     => $finalScore,
            'risk_level'     => $riskLevel,
            'classification' => $classification,
            'evidence'       => $items,
            'disclaimer'     => 'Risk score reflects weighted technical indicators and recorded threat intelligence, not a guaranteed mathematical probability of fraud.',
        ];
    }

    public function classifyScore(int $score): string
    {
        if ($score >= (int)$this->thresholds['critical_min']) {
            return 'Critical';
        }
        if ($score >= ((int)$this->thresholds['medium_max'] + 1)) {
            return 'High';
        }
        if ($score >= ((int)$this->thresholds['low_max'] + 1)) {
            return 'Medium';
        }
        return 'Low';
    }
}
