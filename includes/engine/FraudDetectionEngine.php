<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Central FraudDetectionEngine Facade
 * Entry point uniting URL & Image/Screenshot analyzers, risk scoring, threat intel, and history persistence.
 */
class FraudDetectionEngine
{
    public PDO $pdo;
    public RiskScoringService $scorer;
    public ThreatIntelligenceService $intel;
    public DetectionResultService $results;
    public URLAnalyzer $urlAnalyzer;
    public ImageAnalyzer $imageAnalyzer;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? getDB();
        $this->scorer = new RiskScoringService();
        $this->intel = new ThreatIntelligenceService($this->pdo);
        $this->results = new DetectionResultService($this->pdo);
        $this->urlAnalyzer = new URLAnalyzer($this->pdo, $this->intel, $this->scorer);
        $this->imageAnalyzer = new ImageAnalyzer($this->pdo, $this->intel, $this->scorer);
    }

    public function analyzeUrl(string $url, ?int $userId = null, bool $save = true, array $options = []): array
    {
        $res = $this->urlAnalyzer->analyze($url, $options);
        return $save ? $this->results->saveDetection($res, $userId) : $res;
    }

    public function analyzeImageUpload(array $file, ?int $userId = null, bool $save = true, array $options = []): array
    {
        $res = $this->imageAnalyzer->analyzeUpload($file, $options);
        if ($save && ($res['classification'] ?? '') !== 'invalid_input') {
            return $this->results->saveDetection($res, $userId);
        }
        return $res;
    }
}
