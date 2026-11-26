<?php
/**
 * API: Admin Threat Intelligence & Indicator Management Endpoint
 * Strictly restricted to authenticated Admin users (role === 'admin').
 * GET  /api/admin_threat_intel.php?action=overview|indicators|audit_logs|indicator_detail
 * POST /api/admin_threat_intel.php (verify / mark pending / dispute / update notes)
 */
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../includes/engine/autoload.php';
require_once __DIR__ . '/../auth/auth.php';

$user = currentUser();
if (!$user || ($user['role'] ?? '') !== 'admin') {
    http_response_code(403);
    echo json_encode([
        'success' => false,
        'error'   => 'Forbidden: Level 3 SOC Administrator privileges required.'
    ]);
    exit;
}

$pdo = getDB();

try {
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        $action = trim((string)($_GET['action'] ?? 'overview'));

        if ($action === 'overview') {
            $todayStart = date('Y-m-d 00:00:00');
            $weekStart  = date('Y-m-d 00:00:00', strtotime('-6 days'));
            $monthStart = date('Y-m-d 00:00:00', strtotime('-29 days'));

            // Overall detection counts
            $totals = $pdo->query("
                SELECT
                    COUNT(*) as total_scans,
                    SUM(CASE WHEN detection_type IN ('email_auto','email_manual') THEN 1 ELSE 0 END) as email_scans,
                    SUM(CASE WHEN detection_type = 'qr' THEN 1 ELSE 0 END) as qr_scans,
                    SUM(CASE WHEN detection_type = 'url' THEN 1 ELSE 0 END) as url_scans,
                    SUM(CASE WHEN detection_type = 'phone' THEN 1 ELSE 0 END) as phone_scans,
                    SUM(CASE WHEN detection_type = 'upi' THEN 1 ELSE 0 END) as upi_scans,
                    SUM(CASE WHEN detection_type = 'image' THEN 1 ELSE 0 END) as image_scans,
                    SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) as suspicious_count,
                    SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) as high_risk_count,
                    SUM(CASE WHEN risk_level = 'Critical' THEN 1 ELSE 0 END) as critical_count,
                    SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) as low_risk_count,
                    SUM(CASE WHEN risk_level = 'Inconclusive' THEN 1 ELSE 0 END) as inconclusive_count
                FROM detection_history
            ")->fetch();

            $periodStmt = $pdo->prepare("
                SELECT
                    SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) as daily_scans,
                    SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) as weekly_scans,
                    SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) as monthly_scans
                FROM detection_history
            ");
            $periodStmt->execute([$todayStart, $weekStart, $monthStart]);
            $periods = $periodStmt->fetch();

            // Indicator counts
            $indCounts = $pdo->query("
                SELECT
                    COUNT(*) as total_indicators,
                    SUM(CASE WHEN verification_status = 'verified' THEN 1 ELSE 0 END) as verified_indicators,
                    SUM(CASE WHEN verification_status = 'pending' THEN 1 ELSE 0 END) as pending_indicators,
                    SUM(CASE WHEN verification_status = 'disputed' THEN 1 ELSE 0 END) as disputed_indicators,
                    COALESCE(SUM(pending_reports), 0) as pending_reports_total
                FROM fraud_indicators
            ")->fetch();

            // 7-day trend
            $dailySeries = [];
            for ($i = 6; $i >= 0; $i--) {
                $d = date('Y-m-d', strtotime("-{$i} days"));
                $lbl = date('M d', strtotime("-{$i} days"));
                $st = $pdo->prepare("
                    SELECT
                        COUNT(*) as total,
                        SUM(CASE WHEN risk_level IN ('High','Critical') THEN 1 ELSE 0 END) as high_crit
                    FROM detection_history
                    WHERE DATE(created_at) = ?
                ");
                $st->execute([$d]);
                $r = $st->fetch();
                $dailySeries[] = [
                    'date'      => $d,
                    'label'     => $lbl,
                    'total'     => (int)($r['total'] ?? 0),
                    'high_crit' => (int)($r['high_crit'] ?? 0),
                ];
            }

            // Frequently reported indicators
            $topIndicators = $pdo->query("
                SELECT id, indicator_type, indicator_value, normalized_value, total_reports,
                       verified_reports, pending_reports, disputed_reports, verification_status,
                       primary_category, last_reported_at
                FROM fraud_indicators
                ORDER BY total_reports DESC, verified_reports DESC
                LIMIT 10
            ")->fetchAll();

            // Recent suspicious / high / critical scans
            $recentSuspicious = $pdo->query("
                SELECT scan_ref, detection_type, input_summary, risk_score, risk_level,
                       linked_incident_ref, created_at
                FROM detection_history
                WHERE risk_level IN ('Medium', 'High', 'Critical')
                ORDER BY created_at DESC, id DESC
                LIMIT 12
            ")->fetchAll();

            // Latest investigation records
            $latestScans = $pdo->query("
                SELECT scan_ref, detection_type, input_summary, risk_score, risk_level,
                       summary_text, linked_incident_ref, created_at
                FROM detection_history
                ORDER BY created_at DESC, id DESC
                LIMIT 15
            ")->fetchAll();

            echo json_encode([
                'success' => true,
                'summary' => [
                    'total_scans'         => (int)($totals['total_scans'] ?? 0),
                    'email_scans'         => (int)($totals['email_scans'] ?? 0),
                    'qr_scans'            => (int)($totals['qr_scans'] ?? 0),
                    'url_scans'           => (int)($totals['url_scans'] ?? 0),
                    'phone_scans'         => (int)($totals['phone_scans'] ?? 0),
                    'upi_scans'           => (int)($totals['upi_scans'] ?? 0),
                    'image_scans'         => (int)($totals['image_scans'] ?? 0),
                    'suspicious_count'    => (int)($totals['suspicious_count'] ?? 0),
                    'high_risk_count'     => (int)($totals['high_risk_count'] ?? 0),
                    'critical_count'      => (int)($totals['critical_count'] ?? 0),
                    'low_risk_count'      => (int)($totals['low_risk_count'] ?? 0),
                    'inconclusive_count'  => (int)($totals['inconclusive_count'] ?? 0),
                    'daily_scans'         => (int)($periods['daily_scans'] ?? 0),
                    'weekly_scans'        => (int)($periods['weekly_scans'] ?? 0),
                    'monthly_scans'       => (int)($periods['monthly_scans'] ?? 0),
                    'verified_indicators' => (int)($indCounts['verified_indicators'] ?? 0),
                    'pending_indicators'  => (int)($indCounts['pending_indicators'] ?? 0),
                    'pending_reports'     => (int)($indCounts['pending_reports_total'] ?? 0),
                ],
                'daily_series'       => $dailySeries,
                'top_indicators'     => $topIndicators,
                'recent_suspicious'  => $recentSuspicious,
                'latest_scans'       => $latestScans,
            ]);
            exit;
        }

        if ($action === 'indicators') {
            $type   = trim((string)($_GET['type'] ?? 'all'));
            $status = trim((string)($_GET['status'] ?? 'all'));
            $search = trim((string)($_GET['search'] ?? ''));

            $where = [];
            $params = [];
            if ($type !== '' && $type !== 'all') {
                $where[] = "indicator_type = :t";
                $params['t'] = $type;
            }
            if ($status !== '' && $status !== 'all') {
                $where[] = "verification_status = :s";
                $params['s'] = $status;
            }
            if ($search !== '') {
                $where[] = "(indicator_value LIKE :q1 OR normalized_value LIKE :q2 OR risk_notes LIKE :q3)";
                $params['q1'] = "%{$search}%";
                $params['q2'] = "%{$search}%";
                $params['q3'] = "%{$search}%";
            }
            $wc = count($where) ? 'WHERE ' . implode(' AND ', $where) : '';

            $stmt = $pdo->prepare("
                SELECT * FROM fraud_indicators
                {$wc}
                ORDER BY
                    CASE verification_status WHEN 'pending' THEN 1 WHEN 'verified' THEN 2 ELSE 3 END,
                    total_reports DESC,
                    updated_at DESC
                LIMIT 100
            ");
            $stmt->execute($params);
            echo json_encode(['success' => true, 'data' => $stmt->fetchAll()]);
            exit;
        }

        if ($action === 'indicator_detail') {
            $id = (int)($_GET['id'] ?? 0);
            $stmt = $pdo->prepare("SELECT * FROM fraud_indicators WHERE id = ? LIMIT 1");
            $stmt->execute([$id]);
            $ind = $stmt->fetch();
            if (!$ind) {
                http_response_code(404);
                echo json_encode(['success' => false, 'error' => 'Indicator not found.']);
                exit;
            }
            $rep = $pdo->prepare("SELECT * FROM indicator_reports WHERE indicator_id = ? ORDER BY created_at DESC LIMIT 50");
            $rep->execute([$id]);
            $ind['reports'] = $rep->fetchAll();
            echo json_encode(['success' => true, 'data' => $ind]);
            exit;
        }

        if ($action === 'audit_logs') {
            $logs = $pdo->query("SELECT * FROM admin_audit_logs ORDER BY created_at DESC, id DESC LIMIT 50")->fetchAll();
            echo json_encode(['success' => true, 'data' => $logs]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $raw = file_get_contents('php://input');
        $input = json_decode($raw, true);
        if (!is_array($input)) {
            $input = $_POST;
        }
        fg_require_csrf($input);

        $indicatorId = (int)($input['indicator_id'] ?? 0);
        $newStatus   = trim((string)($input['verification_status'] ?? ''));
        $riskNotes   = trim((string)($input['risk_notes'] ?? ''));

        if ($indicatorId <= 0 || !in_array($newStatus, ['verified', 'pending', 'disputed', 'safe'], true)) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'Valid indicator_id and verification_status (verified|pending|disputed|safe) required.']);
            exit;
        }

        $stmt = $pdo->prepare("SELECT * FROM fraud_indicators WHERE id = ? LIMIT 1");
        $stmt->execute([$indicatorId]);
        $existing = $stmt->fetch();
        if (!$existing) {
            http_response_code(404);
            echo json_encode(['success' => false, 'error' => 'Indicator not found.']);
            exit;
        }

        $now = date('Y-m-d H:i:s');
        $adminId = (int)$user['id'];
        $adminName = (string)$user['name'];

        $pdo->beginTransaction();
        try {
            // Update child reports status consistently when admin verifies/disputes/pends
            $reportTargetStatus = match ($newStatus) {
                'verified' => 'verified',
                'disputed', 'safe' => 'disputed',
                default => 'pending',
            };
            $pdo->prepare("UPDATE indicator_reports SET status = ?, reviewed_by = ?, reviewed_at = ? WHERE indicator_id = ?")
                ->execute([$reportTargetStatus, $adminId, $now, $indicatorId]);

            $counts = $pdo->prepare("
                SELECT
                    COUNT(*) as total,
                    SUM(CASE WHEN status = 'verified' THEN 1 ELSE 0 END) as ver_cnt,
                    SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pend_cnt,
                    SUM(CASE WHEN status = 'disputed' THEN 1 ELSE 0 END) as disp_cnt
                FROM indicator_reports WHERE indicator_id = ?
            ");
            $counts->execute([$indicatorId]);
            $c = $counts->fetch();

            $pdo->prepare("
                UPDATE fraud_indicators
                SET verification_status = ?,
                    risk_notes = ?,
                    total_reports = ?,
                    verified_reports = ?,
                    pending_reports = ?,
                    disputed_reports = ?,
                    verified_by = ?,
                    verified_at = ?,
                    updated_at = ?
                WHERE id = ?
            ")->execute([
                $newStatus,
                $riskNotes !== '' ? $riskNotes : $existing['risk_notes'],
                max((int)$existing['total_reports'], (int)($c['total'] ?? 0)),
                (int)($c['ver_cnt'] ?? 0),
                (int)($c['pend_cnt'] ?? 0),
                (int)($c['disp_cnt'] ?? 0),
                $adminId,
                $newStatus === 'verified' ? $now : $existing['verified_at'],
                $now,
                $indicatorId,
            ]);

            $pdo->prepare("
                INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                VALUES (?, ?, 'INDICATOR_STATUS_UPDATE', 'fraud_indicator', ?, ?, ?, ?, ?, ?)
            ")->execute([
                $adminId,
                $adminName,
                (string)$indicatorId . ' (' . $existing['normalized_value'] . ')',
                $existing['verification_status'],
                $newStatus,
                $riskNotes ?: 'Status updated by SOC Admin',
                fg_client_ip(),
                $now,
            ]);

            $pdo->commit();

            echo json_encode([
                'success' => true,
                'message' => "Indicator '{$existing['normalized_value']}' updated to '{$newStatus}'.",
            ]);
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        exit;
    }

    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
} catch (\Throwable $e) {
    error_log('admin_threat_intel error: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Admin threat intelligence operation failed.']);
}
