<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Detection Result Persistence & History Service
 * Saves standardized detection outputs to detection_history + detection_evidence,
 * supports filtering/searching/deleting, and links scans to official fraud reports.
 */
class DetectionResultService
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    public function saveDetection(array $result, ?int $userId = null): array
    {
        $scanRef = $result['scan_ref'] ?? fg_generate_scan_ref();
        $now = date('Y-m-d H:i:s');
        $inputRef = mb_substr((string)($result['input_reference'] ?? ''), 0, 500);
        $inputHash = hash('sha256', (string)($result['detection_type'] ?? '') . '|' . $inputRef);
        $ip = function_exists('fg_client_ip') ? fg_client_ip() : ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare("
                INSERT INTO detection_history (
                    scan_ref, user_id, detection_type, input_summary, input_hash,
                    risk_score, risk_level, classification, status, external_status,
                    summary_text, recommended_action, raw_result_json, linked_incident_ref,
                    ip_address, created_at
                ) VALUES (
                    :scan_ref, :user_id, :type, :summary, :hash,
                    :score, :level, :class, :status, :ext_status,
                    :sum_text, :action, :raw_json, :inc_ref,
                    :ip, :created
                )
            ");

            $stmt->execute([
                'scan_ref'   => $scanRef,
                'user_id'    => $userId,
                'type'       => $result['detection_type'],
                'summary'    => $inputRef,
                'hash'       => $inputHash,
                'score'      => (int)($result['risk_score'] ?? 0),
                'level'      => $result['risk_level'] ?? 'Low',
                'class'      => $result['classification'] ?? 'low_risk',
                'status'     => $result['status'] ?? 'completed',
                'ext_status' => is_array($result['external_reputation_status'] ?? null)
                    ? ($result['external_reputation_status']['summary'] ?? json_encode($result['external_reputation_status']))
                    : (string)($result['external_reputation_status'] ?? 'not_applicable'),
                'sum_text'   => $result['summary'] ?? '',
                'action'     => $result['recommended_action'] ?? '',
                'raw_json'   => json_encode($result, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?: '{}',
                'inc_ref'    => $result['linked_incident_ref'] ?? null,
                'ip'         => $ip,
                'created'    => $result['analyzed_at'] ?? $now,
            ]);

            $detectionId = (int)$this->pdo->lastInsertId();

            $evStmt = $this->pdo->prepare("
                INSERT INTO detection_evidence (
                    detection_id, category, severity, indicator, title, detail, weight, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ");

            foreach (($result['evidence'] ?? []) as $ev) {
                $evStmt->execute([
                    $detectionId,
                    (string)($ev['category'] ?? 'general'),
                    (string)($ev['severity'] ?? 'Info'),
                    mb_substr((string)($ev['indicator'] ?? ''), 0, 250),
                    mb_substr((string)($ev['title'] ?? 'Indicator'), 0, 250),
                    (string)($ev['detail'] ?? ''),
                    (int)($ev['weight'] ?? 0),
                    (string)($ev['source'] ?? 'local_engine'),
                    $now,
                ]);
            }

            $this->pdo->commit();

            $result['detection_id'] = $detectionId;
            $result['scan_ref']     = $scanRef;
            return $result;
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }

    public function getDetectionByRef(string $scanRef): ?array
    {
        $stmt = $this->pdo->prepare("SELECT * FROM detection_history WHERE scan_ref = ? LIMIT 1");
        $stmt->execute([$scanRef]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $evStmt = $this->pdo->prepare("SELECT * FROM detection_evidence WHERE detection_id = ? ORDER BY weight DESC, id ASC");
        $evStmt->execute([$row['id']]);
        $row['evidence_rows'] = $evStmt->fetchAll();
        $row['parsed_result'] = json_decode((string)$row['raw_result_json'], true) ?: [];
        return $row;
    }

    public function getDetectionById(int $id): ?array
    {
        $stmt = $this->pdo->prepare("SELECT * FROM detection_history WHERE id = ? LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $evStmt = $this->pdo->prepare("SELECT * FROM detection_evidence WHERE detection_id = ? ORDER BY weight DESC, id ASC");
        $evStmt->execute([$row['id']]);
        $row['evidence_rows'] = $evStmt->fetchAll();
        $row['parsed_result'] = json_decode((string)$row['raw_result_json'], true) ?: [];
        return $row;
    }

    public function linkIncident(string $scanRef, string $incidentRef): void
    {
        $this->pdo->prepare("UPDATE detection_history SET linked_incident_ref = ? WHERE scan_ref = ?")
            ->execute([$incidentRef, $scanRef]);
    }

    public function linkConvertedIncident(int $detectionId, string $incidentRef): void
    {
        $this->pdo->prepare("UPDATE detection_history SET linked_incident_ref = ? WHERE id = ?")
            ->execute([$incidentRef, $detectionId]);
    }

    /**
     * Build pre-fill fields for index.php#report-section from a scan_ref or numeric detection ID.
     */
    public function buildPrefillForIncident(string $refOrId): ?array
    {
        $det = ctype_digit($refOrId)
            ? $this->getDetectionById((int)$refOrId)
            : $this->getDetectionByRef($refOrId);
        if (!$det) {
            return null;
        }

        $parsed = $det['parsed_result'] ?? [];
        $type = $det['detection_type'];
        $cat = match ($type) {
            'upi' => 'upi_fraud',
            'qr'  => (($parsed['qr_type'] ?? '') === 'upi_payment' ? 'upi_fraud' : 'phishing'),
            'email_auto', 'email_manual' => ($parsed['category'] ?? 'phishing'),
            'phone' => 'fake_helpline',
            'image' => 'upi_fraud',
            default => 'phishing',
        };
        if (defined('FRAUD_CATEGORIES') && !array_key_exists($cat, FRAUD_CATEGORIES)) {
            $cat = 'other';
        }

        $sev = in_array($det['risk_level'], ['Critical', 'High', 'Medium', 'Low'], true)
            ? $det['risk_level']
            : 'Medium';

        $evLines = array_map(fn($ev) => "- [{$ev['severity']}] {$ev['title']}: {$ev['detail']}", $det['evidence_rows'] ?? []);
        $desc = "Escalated from Fraud Detection Centre Scan ({$det['scan_ref']}).\n"
              . "Summary: " . ($det['summary_text'] ?: $det['input_summary']) . "\n\n"
              . "Detected Evidence:\n" . implode("\n", $evLines);

        $suspectLines = ["Scan Reference: {$det['scan_ref']}", "Module: {$type}", "Submitted Input: {$det['input_summary']}"];
        if (!empty($parsed['normalized_url']))    $suspectLines[] = "URL: {$parsed['normalized_url']}";
        if (!empty($parsed['normalized_upi']))    $suspectLines[] = "UPI VPA: {$parsed['normalized_upi']}";
        if (!empty($parsed['normalized_number'])) $suspectLines[] = "Phone: {$parsed['normalized_number']}";
        if (!empty($parsed['sender_email']))      $suspectLines[] = "Sender Email: {$parsed['sender_email']}";
        if (!empty($parsed['extracted_payment_fields']['utr_ids'])) {
            $suspectLines[] = "UTR(s): " . implode(', ', $parsed['extracted_payment_fields']['utr_ids']);
        }

        return [
            'detection_id'           => (int)$det['id'],
            'scan_ref'               => $det['scan_ref'],
            'converted_incident_ref' => $det['linked_incident_ref'] ?? null,
            'title'                  => mb_substr("[Detection {$det['scan_ref']}] Suspicious {$type} activity: {$det['input_summary']}", 0, 200),
            'category'               => $cat,
            'severity'               => $sev,
            'description'            => $desc,
            'suspect_details'        => implode("\n", $suspectLines),
        ];
    }
}
