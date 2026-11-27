<?php
namespace FraudGuard\Engine;

use PDO;

/**
 * Image & Fake Payment Screenshot Analyzer
 * - Secure image upload validation (finfo MIME, getimagesize(), size limit, randomized filename)
 * - OCR text extraction via Tesseract CLI (when installed) or client-side Tesseract.js text
 * - Payment field parsing & consistency checks (UTR/Txn ID, UPI IDs, amounts, dates, status)
 * - Cross-checks extracted UPI IDs & phone numbers against FraudGuard threat database
 * - EXIF & binary JPEG/PNG metadata inspection (editing software signatures, dimensions, compression)
 * - Optional external ML image classification endpoint hook (no fabricated AI confidence!)
 */
class ImageAnalyzer
{
    private PDO $pdo;
    private ThreatIntelligenceService $intel;
    private RiskScoringService $scorer;

    private const MAX_FILE_BYTES = 5242880; // 5 MB
    private const ALLOWED_MIMES = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/webp' => 'webp',
    ];

    private const EDITING_SOFTWARE_SIGS = [
        'photoshop', 'adobe', 'gimp', 'canva', 'picsart', 'pixellab', 'snapseed',
        'lightroom', 'coreldraw', 'illustrator', 'paint.net', 'figma', 'photopea', 'inshot'
    ];

    public function __construct(
        PDO $pdo,
        ThreatIntelligenceService $intel,
        RiskScoringService $scorer
    ) {
        $this->pdo = $pdo;
        $this->intel = $intel;
        $this->scorer = $scorer;
    }

    /**
     * Validate and store an uploaded image securely, then analyze it.
     */
    public function analyzeUpload(array $file, array $options = []): array
    {
        if (empty($file) || ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            return $this->errorResult('Upload failed or no image selected.');
        }
        $size = (int)($file['size'] ?? 0);
        if ($size <= 0 || $size > self::MAX_FILE_BYTES) {
            return $this->errorResult('Image size must be between 1 byte and 5 MB.');
        }

        $tmpPath = (string)($file['tmp_name'] ?? '');
        if ($tmpPath === '' || !is_uploaded_file($tmpPath)) {
            return $this->errorResult('Invalid upload source.');
        }

        // Strict MIME check (safe with or without fileinfo extension)
        $mime = fg_detect_image_mime($tmpPath);
        if (!isset(self::ALLOWED_MIMES[$mime])) {
            return $this->errorResult("Unsupported or unsafe image MIME type '" . ($mime ?: 'unknown') . "'. Allowed: JPEG, PNG, WEBP.");
        }

        // Strict image dimensions & header validation
        $imgInfo = @getimagesize($tmpPath);
        if ($imgInfo === false || empty($imgInfo[0]) || empty($imgInfo[1])) {
            return $this->errorResult('Uploaded file is corrupt or not a valid raster image.');
        }
        $width  = (int)$imgInfo[0];
        $height = (int)$imgInfo[1];
        if ($width < 32 || $height < 32 || $width > 12000 || $height > 12000) {
            return $this->errorResult("Image dimensions ({$width}x{$height}) are outside safe bounds (32px to 12000px).");
        }

        // Store safely with randomized filename & non-executable directory
        $uploadDir = __DIR__ . '/../../uploads/evidence';
        if (!is_dir($uploadDir)) {
            @mkdir($uploadDir, 0750, true);
        }
        $htaccess = $uploadDir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents($htaccess, "Options -ExecCGI\nphp_flag engine off\nRemoveHandler .php .phtml .php3 .php4 .php5\n");
        }

        $ext = self::ALLOWED_MIMES[$mime];
        $safeFilename = 'ev_' . date('Ymd_His') . '_' . bin2hex(random_bytes(8)) . '.' . $ext;
        $destPath = $uploadDir . DIRECTORY_SEPARATOR . $safeFilename;

        if (!move_uploaded_file($tmpPath, $destPath)) {
            return $this->errorResult('Failed to store uploaded evidence image.');
        }

        $origName = basename((string)($file['name'] ?? $safeFilename));
        return $this->analyzeStoredImage($destPath, [
            'original_name' => $origName,
            'stored_name'   => $safeFilename,
            'mime'          => $mime,
            'size_bytes'    => $size,
            'width'         => $width,
            'height'        => $height,
            'context_type'  => $options['context_type'] ?? 'payment_screenshot',
            'client_ocr'    => (string)($options['client_ocr'] ?? ''),
        ]);
    }

    /**
     * Analyze a validated image file on disk.
     */
    public function analyzeStoredImage(string $filePath, array $meta): array
    {
        $fileHash = hash_file('sha256', $filePath);
        $width    = (int)($meta['width'] ?? 0);
        $height   = (int)($meta['height'] ?? 0);
        $mime     = (string)($meta['mime'] ?? 'image/jpeg');
        $size     = (int)($meta['size_bytes'] ?? @filesize($filePath));
        $context  = (string)($meta['context_type'] ?? 'payment_screenshot');

        $evidence = [];

        // 1. Metadata & EXIF Manipulation Inspection
        $metadataReport = $this->inspectImageMetadata($filePath, $mime, $width, $height, $size);
        if (!empty($metadataReport['editing_software'])) {
            $evidence[] = RiskScoringService::evidence(
                'img_editing_software',
                'image_manipulation',
                'High',
                'Image Editing Software Signature Detected (' . implode(', ', $metadataReport['editing_software']) . ')',
                'Embedded metadata references graphics editing software (' . implode(', ', $metadataReport['editing_software']) . '). Genuine UPI/banking app screenshots do not pass through photo editors.',
                45,
                'exif',
                implode(', ', $metadataReport['editing_software']),
                'img_manipulation'
            );
        }
        if ($metadataReport['suspicious_aspect_or_compression']) {
            $evidence[] = RiskScoringService::evidence(
                'img_compression_anomaly',
                'image_manipulation',
                'Low',
                'Unusual Compression / Dimension Characteristics',
                $metadataReport['compression_note'],
                12,
                'exif',
                "{$width}x{$height}",
                'img_manipulation'
            );
        }

        // 2. Duplicate / Previously Reported Image Hash Check
        $dupStmt = $this->pdo->prepare("SELECT scan_ref, risk_level, created_at FROM detection_history WHERE detection_type = 'image' AND input_hash = ? LIMIT 3");
        $dupStmt->execute([hash('sha256', 'image|' . $fileHash)]);
        $prevScans = $dupStmt->fetchAll();
        if (!empty($prevScans)) {
            $refs = implode(', ', array_column($prevScans, 'scan_ref'));
            $evidence[] = RiskScoringService::evidence(
                'img_duplicate_hash',
                'image_evidence',
                'Medium',
                'Previously Analyzed Image Hash Found',
                "This exact image file (SHA-256) was previously submitted in scan(s): {$refs}.",
                18,
                'community_db',
                substr($fileHash, 0, 16)
            );
        }

        // 3. OCR Extraction (Server Tesseract CLI if available, or Client Tesseract.js text if supplied)
        $ocrResult = $this->performOcr($filePath, (string)($meta['client_ocr'] ?? ''));
        $ocrText = $ocrResult['text'];

        // 4. Parse Payment Fields & Inconsistencies
        $parsedFields = $this->extractPaymentFields($ocrText);

        if ($context === 'payment_screenshot' && $ocrResult['available']) {
            if (mb_strlen(trim($ocrText)) >= 15) {
                if (empty($parsedFields['utr_ids']) && empty($parsedFields['amounts'])) {
                    $evidence[] = RiskScoringService::evidence(
                        'img_missing_payment_fields',
                        'payment_evidence',
                        'Medium',
                        'Missing Standard Payment Reference / Amount in Purported Payment Screenshot',
                        'OCR ran on this payment screenshot but could not detect a standard 12-digit UTR / transaction ID or INR amount.',
                        25,
                        'ocr',
                        'missing_utr_or_amount',
                        'payment_consistency'
                    );
                } elseif (!empty($parsedFields['amounts']) && empty($parsedFields['utr_ids']) && !empty($parsedFields['status_keywords'])) {
                    $evidence[] = RiskScoringService::evidence(
                        'img_missing_utr',
                        'payment_evidence',
                        'High',
                        'Payment Status Shown Without Verifiable UTR / Reference Number',
                        'Screenshot displays a payment amount and status (' . implode(', ', $parsedFields['status_keywords']) . ') but lacks a 12-digit UTR or bank transaction ID. Forged payment apps frequently omit valid UTRs.',
                        38,
                        'ocr',
                        implode(', ', $parsedFields['amounts']),
                        'payment_consistency'
                    );
                }

                // Conflicting amounts
                if (count($parsedFields['unique_amounts']) > 1) {
                    $evidence[] = RiskScoringService::evidence(
                        'img_conflicting_amounts',
                        'payment_evidence',
                        'High',
                        'Multiple Conflicting Payment Amounts Detected',
                        'OCR detected different currency amounts (' . implode(', ', $parsedFields['unique_amounts']) . ') within the same receipt.',
                        32,
                        'ocr',
                        implode(', ', $parsedFields['unique_amounts']),
                        'payment_consistency'
                    );
                }

                // Suspicious scam wording inside screenshot / ad
                if (preg_match('/(scan\s*to\s*receive|enter\s*pin\s*to\s*receive|digital\s*arrest|rbi\s*escrow|guaranteed\s*\d+%|withdrawal\s*fee|advance\s*tax|kyc\s*blocked)/i', $ocrText, $sm)) {
                    $evidence[] = RiskScoringService::evidence(
                        'img_scam_text',
                        'social_engineering',
                        'Critical',
                        "Scam / Fraud Wording Detected in Image Text ('{$sm[1]}')",
                        "Extracted image text contains known Indian fraud phrasing ('{$sm[1]}').",
                        50,
                        'ocr',
                        $sm[1]
                    );
                }
            }
        }

        // 5. Cross-check OCR-extracted identifiers against FraudGuard Threat Intelligence DB
        $matchedUpiReports = [];
        foreach ($parsedFields['upi_ids'] as $vpa) {
            $normVpa = ThreatIntelligenceService::normalizeIndicator('upi', $vpa);
            $lookup = $this->intel->lookupIndicator('upi', $normVpa);
            $mentions = $this->intel->searchIncidentMentions($normVpa);
            $matchedUpiReports[] = [
                'upi_id'     => $vpa,
                'risk_score' => $lookup['found'] ? ($lookup['verification_status'] === 'verified' ? 85 : 55) : (!empty($mentions) ? 60 : 0),
                'risk_level' => $lookup['found'] ? ($lookup['verification_status'] === 'verified' ? 'Critical' : 'Medium') : (!empty($mentions) ? 'High' : 'Unverified'),
                'db_status'  => $lookup['status_label'],
            ];
            if ($lookup['found'] || !empty($mentions)) {
                $wt = ($lookup['found'] && $lookup['verification_status'] === 'verified') ? 55 : 40;
                $evidence[] = RiskScoringService::evidence(
                    'img_upi_flagged_' . md5($vpa),
                    'upi_fraud',
                    $wt >= 50 ? 'Critical' : 'High',
                    "Extracted Identifier Flagged ({$vpa})",
                    "Identifier '{$vpa}' matches previously reported fraud records in FraudGuard threat database.",
                    $wt,
                    'community_db',
                    $vpa
                );
            }
        }

        $matchedPhoneReports = [];
        foreach ($parsedFields['phone_numbers'] as $ph) {
            $normPh = ThreatIntelligenceService::normalizeIndicator('phone', $ph);
            $lookup = $this->intel->lookupIndicator('phone', $normPh);
            $mentions = $this->intel->searchIncidentMentions($normPh);
            $matchedPhoneReports[] = [
                'phone'      => $normPh ?: $ph,
                'risk_score' => $lookup['found'] ? ($lookup['verification_status'] === 'verified' ? 85 : 55) : (!empty($mentions) ? 60 : 0),
                'risk_level' => $lookup['found'] ? ($lookup['verification_status'] === 'verified' ? 'Critical' : 'Medium') : (!empty($mentions) ? 'High' : 'Unverified'),
                'db_status'  => $lookup['status_label'],
            ];
            if ($lookup['found'] || !empty($mentions)) {
                $wt = ($lookup['found'] && $lookup['verification_status'] === 'verified') ? 50 : 35;
                $evidence[] = RiskScoringService::evidence(
                    'img_phone_flagged_' . md5($ph),
                    'fraud_indicator',
                    $wt >= 50 ? 'Critical' : 'High',
                    "Extracted Phone Number Flagged ({$normPh})",
                    "Number '{$normPh}' matches previously reported fraud records in FraudGuard threat database.",
                    $wt,
                    'community_db',
                    $normPh ?: $ph
                );
            }
        }

        // 6. Optional External AI/ML Image Classification API Hook
        $mlResult = $this->checkOptionalMlClassifier($filePath, $mime);
        if ($mlResult['status'] === 'checked' && !empty($mlResult['label'])) {
            $isManipOrAi = in_array($mlResult['label'], ['manipulated', 'ai_generated', 'fake_receipt'], true);
            $evidence[] = RiskScoringService::evidence(
                'img_ml_classifier',
                'image_ml',
                $isManipOrAi ? 'High' : 'Info',
                'External ML Image Classifier: ' . $mlResult['label'],
                $mlResult['message'],
                $isManipOrAi ? 45 : 0,
                'ml_classifier',
                $mlResult['label']
            );
        }

        $sufficient = $ocrResult['available'] || !empty($metadataReport['editing_software']) || !empty($prevScans) || $mlResult['status'] === 'checked';
        $scored = $this->scorer->score($evidence, $sufficient);

        // Distinguish image classification category clearly
        $imageVerdictCategory = 'inconclusive_image';
        if (!empty($metadataReport['editing_software']) || ($mlResult['label'] ?? '') === 'manipulated') {
            $imageVerdictCategory = 'potentially_manipulated_screenshot';
        } elseif (($mlResult['label'] ?? '') === 'ai_generated') {
            $imageVerdictCategory = 'ai_generated_image';
        } elseif ($scored['risk_score'] >= 30) {
            $imageVerdictCategory = 'suspicious_payment_evidence';
        } elseif ($ocrResult['available'] && $scored['risk_score'] < 30) {
            $imageVerdictCategory = 'no_manipulation_or_fraud_indicators_detected';
        }

        $recommended = match ($scored['risk_level']) {
            'Critical', 'High' => 'Treat this screenshot/image as untrusted. Verify the transaction directly inside your bank passbook or official UPI app before releasing goods or funds.',
            'Medium' => 'Verify the UTR/reference number directly in your bank statement. Do not rely solely on screenshots sent by buyers or strangers.',
            'Inconclusive' => 'OCR or automated metadata evidence was insufficient for a definitive verdict. Verify any claimed payment directly in your banking app.',
            default => 'No tampering software signatures or flagged identifiers were detected locally. Still confirm settled funds directly in your bank account.',
        };

        return [
            'detection_type'             => 'image',
            'input_reference'            => ($meta['original_name'] ?? 'uploaded-image') . " ({$width}x{$height}, " . substr($fileHash, 0, 12) . ')',
            'file_hash_sha256'           => $fileHash,
            'file_meta'                  => [
                'original_name' => $meta['original_name'] ?? '',
                'stored_name'   => $meta['stored_name'] ?? '',
                'mime'          => $mime,
                'size_bytes'    => $size,
                'width'         => $width,
                'height'        => $height,
            ],
            'image_classification'       => $imageVerdictCategory,
            'metadata_inspection'        => $metadataReport,
            'ocr'                        => $ocrResult,
            'extracted_payment_fields'   => $parsedFields,
            'matched_upi_reports'        => $matchedUpiReports,
            'matched_phone_reports'      => $matchedPhoneReports,
            'ml_classification'          => $mlResult,
            'risk_score'                 => $scored['risk_score'],
            'risk_level'                 => $scored['risk_level'],
            'classification'             => $scored['classification'],
            'findings'                   => array_map(fn($e) => $e['title'] . ': ' . $e['detail'], $scored['evidence']),
            'evidence'                   => $scored['evidence'],
            'external_reputation_status' => $mlResult['status'],
            'recommended_action'         => $recommended,
            'summary'                    => "Image '{$meta['original_name']}': " . str_replace('_', ' ', ucfirst($imageVerdictCategory)) . " ({$scored['risk_level']}, {$scored['risk_score']}/100).",
            'disclaimer'                 => $scored['disclaimer'],
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }

    private function inspectImageMetadata(string $filePath, string $mime, int $width, int $height, int $size): array
    {
        $softwareMatches = [];
        $exifSummary = [];
        $exifAvailable = false;

        if ($mime === 'image/jpeg' && function_exists('exif_read_data')) {
            $exifAvailable = true;
            $exif = @exif_read_data($filePath, 'ANY_TAG', true);
            if (is_array($exif)) {
                foreach ($exif as $section => $data) {
                    if (is_array($data)) {
                        foreach ($data as $k => $v) {
                            if (is_scalar($v) && in_array(strtolower($k), ['software', 'make', 'model', 'datetime', 'datetimeoriginal', 'processingsoftware'], true)) {
                                $exifSummary["{$section}.{$k}"] = mb_substr((string)$v, 0, 120);
                            }
                        }
                    }
                }
            }
        }

        // Pure-PHP binary header scan for software tags (works even without php_exif extension!)
        $headBytes = (string)@file_get_contents($filePath, false, null, 0, 65536);
        $lowHead = strtolower($headBytes);
        foreach (self::EDITING_SOFTWARE_SIGS as $sig) {
            if (str_contains($lowHead, $sig)) {
                $softwareMatches[] = ucfirst($sig);
            }
        }
        $softwareMatches = array_values(array_unique($softwareMatches));

        // Compression / bits-per-pixel heuristic
        $pixels = max(1, $width * $height);
        $bpp = ($size * 8) / $pixels;
        $compressionNote = sprintf('Dimensions %dx%d px, %.2f KB (%.2f bits/pixel).', $width, $height, $size / 1024, $bpp);
        $suspiciousComp = ($bpp < 0.08 && $mime === 'image/jpeg');
        if ($suspiciousComp) {
            $compressionNote .= ' Very low bits-per-pixel ratio indicates aggressive recompression.';
        }

        return [
            'exif_extension_loaded'            => $exifAvailable,
            'exif_fields'                      => $exifSummary,
            'editing_software'                 => $softwareMatches,
            'bits_per_pixel'                   => round($bpp, 3),
            'suspicious_aspect_or_compression' => $suspiciousComp,
            'compression_note'                 => $compressionNote,
        ];
    }

    private function performOcr(string $filePath, string $clientOcr): array
    {
        $tesseractBin = $this->findTesseractBinary();
        if ($tesseractBin !== null) {
            $cmd = escapeshellarg($tesseractBin) . ' ' . escapeshellarg($filePath) . ' stdout --psm 6 2>&1';
            $output = [];
            $code = 0;
            @exec($cmd, $output, $code);
            $text = trim(implode("\n", $output));
            if ($code === 0 && $text !== '') {
                return [
                    'available' => true,
                    'engine'    => 'Tesseract OCR (Server CLI)',
                    'text'      => $text,
                    'message'   => 'Text extracted server-side via Tesseract OCR.',
                ];
            }
        }

        if (trim($clientOcr) !== '') {
            return [
                'available' => true,
                'engine'    => 'Tesseract.js OCR (Browser Worker)',
                'text'      => trim($clientOcr),
                'message'   => 'Text extracted via browser Tesseract.js OCR.',
            ];
        }

        return [
            'available' => false,
            'engine'    => 'unavailable',
            'text'      => '',
            'message'   => 'Server Tesseract OCR binary is not installed and no browser OCR text was supplied. Install Tesseract OCR or allow browser OCR to inspect screenshot text.',
        ];
    }

    private function findTesseractBinary(): ?string
    {
        $configured = $this->intel->getSetting('tesseract_path', 'TESSERACT_PATH');
        if ($configured !== '' && is_file($configured)) {
            return $configured;
        }
        $candidates = [
            'C:\\Program Files\\Tesseract-OCR\\tesseract.exe',
            'C:\\Program Files (x86)\\Tesseract-OCR\\tesseract.exe',
            '/usr/bin/tesseract',
            '/usr/local/bin/tesseract',
        ];
        foreach ($candidates as $c) {
            if (is_file($c)) {
                return $c;
            }
        }
        return null;
    }

    public function extractPaymentFields(string $text): array
    {
        $utrs = [];
        if (preg_match_all('/\b(\d{12})\b/', $text, $um)) {
            $utrs = array_values(array_unique($um[1]));
        }
        if (preg_match_all('/\b(?:UTR|Ref(?:\.|erence)?\s*(?:No|ID)?|Txn\s*ID|Transaction\s*ID)\s*[:#\-]?\s*([A-Z0-9]{8,24})/i', $text, $tm)) {
            $utrs = array_values(array_unique(array_merge($utrs, $tm[1])));
        }

        $upis = [];
        if (preg_match_all('/\b([a-z0-9.\-_]{2,64}@[a-z0-9]{2,32})\b/i', $text, $vm)) {
            foreach ($vm[1] as $cand) {
                $low = strtolower($cand);
                if (!preg_match('/\.(com|in|org|net|co)$/', $low)) {
                    $upis[] = $low;
                }
            }
            $upis = array_values(array_unique($upis));
        }

        $amounts = [];
        if (preg_match_all('/(?:₹|Rs\.?|INR)\s*([0-9][0-9,]*(?:\.\d{1,2})?)/i', $text, $am)) {
            foreach ($am[1] as $a) {
                $amounts[] = '₹' . $a;
            }
        }

        $dates = [];
        if (preg_match_all('/\b(\d{1,2}[\/\-](?:\d{1,2}|[A-Za-z]{3})[\/\-]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4})\b/i', $text, $dm)) {
            $dates = array_values(array_unique($dm[1]));
        }

        $phones = [];
        if (preg_match_all('/(?:\+91[\s\-]?)?([6-9]\d{9})\b/', $text, $pm)) {
            $phones = array_values(array_unique(array_map(fn($p) => '+91' . $p, $pm[1])));
        }

        $statusKeywords = [];
        if (preg_match_all('/\b(paid\s*successfully|payment\s*successful|transaction\s*successful|completed|debited|credited|failed|pending)\b/i', $text, $sm)) {
            $statusKeywords = array_values(array_unique(array_map('strtolower', $sm[1])));
        }

        return [
            'utr_ids'         => $utrs,
            'upi_ids'         => $upis,
            'amounts'         => $amounts,
            'unique_amounts'  => array_values(array_unique($amounts)),
            'dates'           => $dates,
            'phone_numbers'   => $phones,
            'status_keywords' => $statusKeywords,
        ];
    }

    private function checkOptionalMlClassifier(string $filePath, string $mime): array
    {
        $endpoint = $this->intel->getSetting('image_ml_api_url', 'IMAGE_ML_API_URL');
        if ($endpoint === '') {
            return [
                'configured' => false,
                'status'     => 'not_configured',
                'label'      => null,
                'message'    => 'Optional AI/ML image classifier endpoint is not configured.',
            ];
        }
        if (!function_exists('curl_init')) {
            return ['configured' => true, 'status' => 'unavailable', 'label' => null, 'message' => 'cURL unavailable.'];
        }
        $apiKey = $this->intel->getSetting('image_ml_api_key', 'IMAGE_ML_API_KEY');
        $cfile = new \CURLFile($filePath, $mime, basename($filePath));
        $ch = curl_init($endpoint);
        $headers = ['Accept: application/json'];
        if ($apiKey !== '') {
            $headers[] = 'Authorization: Bearer ' . $apiKey;
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => ['image' => $cfile],
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($code !== 200 || !$resp) {
            return ['configured' => true, 'status' => 'unavailable', 'label' => null, 'message' => "ML classifier unavailable (HTTP {$code})."];
        }
        $json = json_decode($resp, true);
        return [
            'configured' => true,
            'status'     => 'checked',
            'label'      => $json['label'] ?? 'inconclusive',
            'confidence' => $json['confidence'] ?? null,
            'message'    => $json['explanation'] ?? 'Classified by configured external image model.',
        ];
    }

    private function errorResult(string $msg): array
    {
        return [
            'detection_type'             => 'image',
            'input_reference'            => 'Upload rejected',
            'image_classification'       => 'validation_error',
            'risk_score'                 => 0,
            'risk_level'                 => 'Inconclusive',
            'classification'             => 'invalid_input',
            'findings'                   => [$msg],
            'evidence'                   => [
                RiskScoringService::evidence('img_upload_error', 'validation', 'Info', 'Image Validation Failed', $msg, 0, 'local_engine', '')
            ],
            'external_reputation_status' => 'skipped',
            'recommended_action'         => 'Upload a valid JPEG, PNG, or WEBP image under 5 MB.',
            'summary'                    => $msg,
            'analyzed_at'                => date('Y-m-d H:i:s'),
        ];
    }
}
