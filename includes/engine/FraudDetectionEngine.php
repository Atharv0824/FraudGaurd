<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Central FraudDetectionEngine Facade
 * Single entry point uniting all detection analyzers, risk scoring, threat intel, and history persistence.
 */
class FraudDetectionEngine
{
    public PDO $pdo;
    public RiskScoringService $scorer;
    public ThreatIntelligenceService $intel;
    public DetectionResultService $results;
    public URLAnalyzer $urlAnalyzer;
    public PhoneAnalyzer $phoneAnalyzer;
    public UPIAnalyzer $upiAnalyzer;
    public QRAnalyzer $qrAnalyzer;
    public EmailAnalyzer $emailAnalyzer;
    public ImageAnalyzer $imageAnalyzer;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? getDB();
        $this->scorer = new RiskScoringService();
        $this->intel = new ThreatIntelligenceService($this->pdo);
        $this->results = new DetectionResultService($this->pdo);
        $this->urlAnalyzer = new URLAnalyzer($this->pdo, $this->intel, $this->scorer);
        $this->phoneAnalyzer = new PhoneAnalyzer($this->pdo, $this->intel, $this->scorer);
        $this->upiAnalyzer = new UPIAnalyzer($this->pdo, $this->intel, $this->scorer);
        $this->qrAnalyzer = new QRAnalyzer($this->pdo, $this->urlAnalyzer, $this->upiAnalyzer, $this->scorer);
        $this->emailAnalyzer = new EmailAnalyzer($this->pdo, $this->urlAnalyzer, $this->intel, $this->scorer);
        $this->imageAnalyzer = new ImageAnalyzer($this->pdo, $this->intel, $this->upiAnalyzer, $this->phoneAnalyzer, $this->scorer);
    }

    public function analyzeUrl(string $url, ?int $userId = null, bool $save = true, array $options = []): array
    {
        $res = $this->urlAnalyzer->analyze($url, $options);
        return $save ? $this->results->saveDetection($res, $userId) : $res;
    }

    public function analyzeQr(string $decodedPayload, ?int $userId = null, bool $save = true, array $meta = []): array
    {
        $res = $this->qrAnalyzer->analyzeDecodedPayload($decodedPayload, $meta);
        return $save ? $this->results->saveDetection($res, $userId) : $res;
    }

    public function analyzePhone(string $phone, ?int $userId = null, bool $save = true): array
    {
        $res = $this->phoneAnalyzer->analyze($phone);
        return $save ? $this->results->saveDetection($res, $userId) : $res;
    }

    public function analyzeUpi(string $upi, ?int $userId = null, bool $save = true): array
    {
        $res = $this->upiAnalyzer->analyze($upi);
        return $save ? $this->results->saveDetection($res, $userId) : $res;
    }

    public function analyzeEmail(array $input, string $mode = 'email_manual', ?int $userId = null, bool $save = true): array
    {
        $res = $this->emailAnalyzer->analyze($input, $mode);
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
