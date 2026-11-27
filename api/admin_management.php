<?php
/**
 * API: Admin Central Management & Officer Assignment Endpoint
 * Restricted strictly to 'admin' role.
 */

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/security.php';
require_once __DIR__ . '/../includes/WorkflowService.php';
require_once __DIR__ . '/../includes/email_analyzer.php';
require_once __DIR__ . '/../config/constants.php';

$admin = requireApiRole(['admin']);
$pdo = getDB();
$wf = new WorkflowService($pdo);
$method = $_SERVER['REQUEST_METHOD'];

try {
    if ($method === 'GET') {
        $action = trim((string)($_GET['action'] ?? 'overview'));

        if ($action === 'overview') {
            $wf->checkOverdueAndNotify();
            $now = date('Y-m-d H:i:s');

            $totalCitizens = (int)$pdo->query("SELECT COUNT(*) FROM users WHERE LOWER(role) IN ('citizen', 'user')")->fetchColumn();
            $totalOfficers = (int)$pdo->query("SELECT COUNT(*) FROM officers")->fetchColumn();
            $newRequests = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE status = 'New'")->fetchColumn();
            $unassigned = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE assigned_officer_id IS NULL AND status NOT IN ('Resolved', 'False Positive')")->fetchColumn();
            $assigned = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE assigned_officer_id IS NOT NULL AND status NOT IN ('Resolved', 'False Positive')")->fetchColumn();
            $inProgress = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE status = 'Under Investigation'")->fetchColumn();
            $pending = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE status IN ('Pending Action', 'Escalated')")->fetchColumn();
            $completed = (int)$pdo->query("SELECT COUNT(*) FROM incidents WHERE status IN ('Resolved', 'False Positive')")->fetchColumn();

            $overdueStmt = $pdo->prepare("SELECT COUNT(*) FROM incidents WHERE due_at IS NOT NULL AND due_at < ? AND status NOT IN ('Resolved', 'False Positive')");
            $overdueStmt->execute([$now]);
            $overdue = (int)$overdueStmt->fetchColumn();

            $unreadNotifStmt = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND is_read = 0");
            $unreadNotifStmt->execute([(int)$admin['id']]);
            $unreadNotifs = (int)$unreadNotifStmt->fetchColumn();

            $activity = $pdo->query("
                SELECT h.id, h.request_id, i.reference_id, i.title AS request_title,
                       h.updated_by_name, h.updated_by_role, h.previous_status,
                       h.new_status, h.remarks, h.created_at
                FROM request_status_history h
                LEFT JOIN incidents i ON i.id = h.request_id
                ORDER BY h.created_at DESC, h.id DESC
                LIMIT 20
            ")->fetchAll();

            $auditLogs = $pdo->query("
                SELECT id, admin_user_id, admin_name, action, target_type, target_id,
                       old_value, new_value, note, ip_address, created_at
                FROM admin_audit_logs
                ORDER BY created_at DESC, id DESC
                LIMIT 25
            ")->fetchAll();

            echo json_encode([
                'success' => true,
                'metrics' => [
                    'total_citizens'       => $totalCitizens,
                    'total_officers'       => $totalOfficers,
                    'new_requests'         => $newRequests,
                    'unassigned_requests'  => $unassigned,
                    'assigned_requests'    => $assigned,
                    'in_progress_requests' => $inProgress,
                    'pending_requests'     => $pending,
                    'completed_requests'   => $completed,
                    'overdue_requests'     => $overdue,
                    'unread_notifications' => $unreadNotifs,
                ],
                'recent_activity' => $activity,
                'audit_logs'      => $auditLogs,
            ]);
            exit;
        }

        if ($action === 'settings') {
            $nonSecret = [
                'smtp_host'          => getAppSetting($pdo, 'smtp_host', 'SMTP_HOST'),
                'smtp_port'          => getAppSetting($pdo, 'smtp_port', 'SMTP_PORT') ?: '587',
                'smtp_user'          => getAppSetting($pdo, 'smtp_user', 'SMTP_USER'),
                'smtp_from_email'    => getAppSetting($pdo, 'smtp_from_email', 'SMTP_FROM_EMAIL'),
                'otp_from_email'     => getAppSetting($pdo, 'otp_from_email', 'OTP_FROM_EMAIL'),
                'twilio_account_sid' => getAppSetting($pdo, 'twilio_account_sid', 'TWILIO_ACCOUNT_SID'),
                'twilio_from_number' => getAppSetting($pdo, 'twilio_from_number', 'TWILIO_FROM_NUMBER'),
                'google_client_id'   => getAppSetting($pdo, 'google_client_id', 'GOOGLE_CLIENT_ID'),
            ];
            $configuredFlags = [
                'smtp_pass_set'          => getAppSetting($pdo, 'smtp_pass', 'SMTP_PASS') !== '',
                'resend_api_key_set'     => getAppSetting($pdo, 'resend_api_key', 'RESEND_API_KEY') !== '',
                'twilio_auth_token_set'  => getAppSetting($pdo, 'twilio_auth_token', 'TWILIO_AUTH_TOKEN') !== '',
                'fast2sms_api_key_set'   => getAppSetting($pdo, 'fast2sms_api_key', 'FAST2SMS_API_KEY') !== '',
                'google_client_secret_set' => getAppSetting($pdo, 'google_client_secret', 'GOOGLE_CLIENT_SECRET') !== '',
                'gemini_api_key_set'     => getAppSetting($pdo, 'gemini_api_key', 'GEMINI_API_KEY') !== '',
                'virustotal_api_key_set' => getAppSetting($pdo, 'virustotal_api_key', 'VIRUSTOTAL_API_KEY') !== '',
                'safe_browsing_key_set'  => getAppSetting($pdo, 'safe_browsing_api_key', 'GOOGLE_SAFE_BROWSING_KEY') !== '',
            ];
            echo json_encode([
                'success'          => true,
                'settings'         => $nonSecret,
                'configured_flags' => $configuredFlags,
            ]);
            exit;
        }

        if ($action === 'requests') {
            $category   = trim((string)($_GET['category'] ?? ''));
            $location   = trim((string)($_GET['location'] ?? ''));
            $status     = trim((string)($_GET['status'] ?? ''));
            $assignment = trim((string)($_GET['assignment'] ?? 'all'));
            $search     = trim((string)($_GET['search'] ?? ''));
            $limit      = max(1, min(100, (int)($_GET['limit'] ?? 50)));

            $where = [];
            $params = [];

            if ($category !== '' && $category !== 'all') {
                $where[] = 'i.category = :cat';
                $params['cat'] = $category;
            }
            if ($location !== '') {
                $where[] = 'LOWER(COALESCE(i.location, \'\')) LIKE :loc';
                $params['loc'] = '%' . strtolower($location) . '%';
            }
            if ($status !== '' && $status !== 'all') {
                $where[] = 'i.status = :status';
                $params['status'] = $status;
            }
            if ($assignment === 'unassigned') {
                $where[] = "i.assigned_officer_id IS NULL AND i.status NOT IN ('Resolved', 'False Positive')";
            } elseif ($assignment === 'assigned') {
                $where[] = "i.assigned_officer_id IS NOT NULL AND i.status NOT IN ('Resolved', 'False Positive')";
            } elseif ($assignment === 'overdue') {
                $where[] = "i.due_at IS NOT NULL AND i.due_at < :now_due AND i.status NOT IN ('Resolved', 'False Positive')";
                $params['now_due'] = date('Y-m-d H:i:s');
            }
            if ($search !== '') {
                $where[] = '(i.reference_id LIKE :q OR i.title LIKE :q OR i.reporter_name LIKE :q OR COALESCE(i.location, \'\') LIKE :q)';
                $params['q'] = '%' . $search . '%';
            }

            $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

            $sql = "
                SELECT i.id, i.reference_id, i.title, i.category, i.severity, i.status,
                       i.amount_lost, i.currency, i.location, i.reporter_name, i.reporter_email,
                       i.is_anonymous, i.citizen_id, i.assigned_officer_id, i.assigned_investigator,
                       i.due_at, i.version, i.risk_score, i.created_at, i.updated_at,
                       o.officer_code, o.designation AS officer_designation, o.department AS officer_department,
                       o.service_area AS officer_service_area,
                       ou.name AS officer_name,
                       ra.assignment_status, ra.assigned_at, ra.accepted_at
                FROM incidents i
                LEFT JOIN officers o ON o.id = i.assigned_officer_id
                LEFT JOIN users ou ON ou.id = o.user_id
                LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
                {$whereSql}
                ORDER BY
                    CASE WHEN i.assigned_officer_id IS NULL AND i.status NOT IN ('Resolved', 'False Positive') THEN 0 ELSE 1 END,
                    i.created_at DESC
                LIMIT {$limit}
            ";

            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();

            $now = date('Y-m-d H:i:s');
            foreach ($rows as &$r) {
                $r['category_label'] = FRAUD_CATEGORIES[$r['category']]['label'] ?? ucfirst((string)$r['category']);
                $r['is_overdue'] = !empty($r['due_at']) && $r['due_at'] < $now && !in_array($r['status'], ['Resolved', 'False Positive'], true);
            }

            echo json_encode(['success' => true, 'data' => $rows]);
            exit;
        }

        if ($action === 'request_detail') {
            $requestId = (int)($_GET['id'] ?? 0);
            if ($requestId <= 0) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid request id is required.']);
                exit;
            }

            $stmt = $pdo->prepare("
                SELECT i.*,
                       cu.name AS citizen_account_name, cu.email AS citizen_account_email,
                       cu.phone AS citizen_account_phone, cu.location AS citizen_account_location,
                       o.officer_code, o.designation AS officer_designation, o.department AS officer_department,
                       o.service_area AS officer_service_area, o.availability AS officer_availability,
                       ou.name AS officer_name, ou.email AS officer_email, ou.phone AS officer_phone,
                       ra.id AS active_assignment_id, ra.assignment_status, ra.instructions AS assignment_instructions,
                       ra.assigned_at, ra.accepted_at, ra.completed_at
                FROM incidents i
                LEFT JOIN users cu ON cu.id = i.citizen_id
                LEFT JOIN officers o ON o.id = i.assigned_officer_id
                LEFT JOIN users ou ON ou.id = o.user_id
                LEFT JOIN request_assignments ra ON ra.request_id = i.id AND ra.is_active = 1
                WHERE i.id = ?
                LIMIT 1
            ");
            $stmt->execute([$requestId]);
            $request = $stmt->fetch();

            if (!$request) {
                http_response_code(404);
                echo json_encode(['success' => false, 'error' => 'Request not found.']);
                exit;
            }

            $assignHistStmt = $pdo->prepare("
                SELECT ra.*, o.officer_code, o.designation, o.department, ou.name AS officer_name,
                       ab.name AS assigned_by_name
                FROM request_assignments ra
                JOIN officers o ON o.id = ra.officer_id
                JOIN users ou ON ou.id = o.user_id
                LEFT JOIN users ab ON ab.id = ra.assigned_by
                WHERE ra.request_id = ?
                ORDER BY ra.assigned_at DESC, ra.id DESC
            ");
            $assignHistStmt->execute([$requestId]);

            $statusHistStmt = $pdo->prepare("
                SELECT * FROM request_status_history
                WHERE request_id = ?
                ORDER BY created_at DESC, id DESC
            ");
            $statusHistStmt->execute([$requestId]);

            echo json_encode([
                'success'            => true,
                'request'            => $request,
                'assignment_history' => $assignHistStmt->fetchAll(),
                'status_history'     => $statusHistStmt->fetchAll(),
                'officers'           => $wf->listOfficersWithWorkload(),
            ]);
            exit;
        }

        if ($action === 'citizens') {
            $search = trim((string)($_GET['search'] ?? ''));
            $where = "LOWER(u.role) IN ('citizen', 'user')";
            $params = [];
            if ($search !== '') {
                $where .= " AND (u.name LIKE :q OR u.email LIKE :q OR COALESCE(u.phone, '') LIKE :q OR COALESCE(u.location, '') LIKE :q)";
                $params['q'] = '%' . $search . '%';
            }

            $stmt = $pdo->prepare("
                SELECT u.id, u.name, u.email, u.phone, u.location, u.account_status, u.created_at,
                       COUNT(i.id) AS total_requests,
                       SUM(CASE WHEN i.id IS NOT NULL AND i.status NOT IN ('Resolved', 'False Positive') THEN 1 ELSE 0 END) AS active_requests,
                       SUM(CASE WHEN i.status IN ('Resolved', 'False Positive') THEN 1 ELSE 0 END) AS completed_requests
                FROM users u
                LEFT JOIN incidents i ON i.citizen_id = u.id
                WHERE {$where}
                GROUP BY u.id
                ORDER BY u.created_at DESC
            ");
            $stmt->execute($params);
            echo json_encode(['success' => true, 'data' => $stmt->fetchAll()]);
            exit;
        }

        if ($action === 'officers') {
            $search = trim((string)($_GET['search'] ?? ''));
            echo json_encode(['success' => true, 'data' => $wf->listOfficersWithWorkload($search)]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
        exit;
    }

    if ($method === 'POST') {
        $raw = file_get_contents('php://input');
        $input = json_decode($raw, true) ?? $_POST;
        fg_require_csrf(is_array($input) ? $input : []);

        $action = trim((string)($input['action'] ?? ''));

        if ($action === 'assign_officer') {
            $requestId = (int)($input['request_id'] ?? 0);
            $officerId = (int)($input['officer_id'] ?? 0);
            $instructions = trim((string)($input['instructions'] ?? ''));
            $expectedVersion = isset($input['expected_version']) && $input['expected_version'] !== ''
                ? (int)$input['expected_version']
                : null;

            $result = $wf->assignOfficer($requestId, $officerId, $admin, $instructions, $expectedVersion);
            echo json_encode([
                'success' => true,
                'message' => $result['is_reassignment']
                    ? "Request reassigned to {$result['officer_name']}."
                    : "Request assigned to {$result['officer_name']}.",
                'data'    => $result,
            ]);
            exit;
        }

        if ($action === 'toggle_officer_availability') {
            $officerId = (int)($input['officer_id'] ?? 0);
            $availability = trim((string)($input['availability'] ?? 'available'));
            if ($officerId <= 0 || !in_array($availability, ['available', 'busy', 'unavailable'], true)) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid officer_id and availability required.']);
                exit;
            }

            $stmt = $pdo->prepare("SELECT o.id, o.user_id, u.name FROM officers o JOIN users u ON u.id = o.user_id WHERE o.id = ? LIMIT 1");
            $stmt->execute([$officerId]);
            $off = $stmt->fetch();
            if (!$off) {
                http_response_code(404);
                echo json_encode(['success' => false, 'error' => 'Officer not found.']);
                exit;
            }

            $now = date('Y-m-d H:i:s');
            $pdo->prepare("UPDATE officers SET availability = ?, updated_at = ? WHERE id = ?")->execute([$availability, $now, $officerId]);
            $pdo->prepare("
                INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                VALUES (?, ?, 'OFFICER_AVAILABILITY', 'officer', ?, NULL, ?, ?, ?, ?)
            ")->execute([
                (int)$admin['id'],
                $admin['name'],
                (string)$officerId,
                $availability,
                "Set {$off['name']} availability to {$availability}",
                fg_client_ip(),
                $now,
            ]);
            $wf->notifyUser((int)$off['user_id'], 'AVAILABILITY_UPDATED', 'Duty Availability Updated', "Administrator updated your duty status to " . ucfirst($availability) . ".");

            echo json_encode(['success' => true, 'availability' => $availability]);
            exit;
        }

        if ($action === 'update_citizen_status') {
            $citizenId = (int)($input['citizen_id'] ?? 0);
            $status = trim((string)($input['account_status'] ?? 'active'));
            if ($citizenId <= 0 || !in_array($status, ['active', 'suspended'], true)) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid citizen_id and account_status required.']);
                exit;
            }

            $pdo->prepare("UPDATE users SET account_status = ? WHERE id = ? AND LOWER(role) IN ('citizen', 'user')")
                ->execute([$status, $citizenId]);

            $pdo->prepare("
                INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                VALUES (?, ?, 'CITIZEN_STATUS', 'user', ?, NULL, ?, ?, ?, ?)
            ")->execute([
                (int)$admin['id'],
                $admin['name'],
                (string)$citizenId,
                $status,
                "Updated citizen account status to {$status}",
                fg_client_ip(),
                date('Y-m-d H:i:s'),
            ]);

            echo json_encode(['success' => true, 'account_status' => $status]);
            exit;
        }

        if ($action === 'create_officer') {
            $name = trim((string)($input['name'] ?? ''));
            $email = strtolower(trim((string)($input['email'] ?? '')));
            $password = (string)($input['password'] ?? '');
            $phone = trim((string)($input['phone'] ?? ''));
            $designation = trim((string)($input['designation'] ?? 'Cyber Crime Inspector'));
            $department = trim((string)($input['department'] ?? 'Cyber Defense Unit'));
            $serviceArea = trim((string)($input['service_area'] ?? 'India'));
            $maxCases = max(1, min(50, (int)($input['max_active_cases'] ?? 8)));

            if (strlen($name) < 2 || strlen($password) < 8) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => 'Valid name and password (8+ chars) are required.']);
                exit;
            }
            $emailCheck = fg_validate_real_email($email);
            if (!$emailCheck['valid']) {
                http_response_code(400);
                echo json_encode(['success' => false, 'error' => $emailCheck['error']]);
                exit;
            }

            $chk = $pdo->prepare("SELECT id FROM users WHERE LOWER(email) = ? LIMIT 1");
            $chk->execute([$email]);
            if ($chk->fetch()) {
                http_response_code(409);
                echo json_encode(['success' => false, 'error' => 'An account with this email already exists.']);
                exit;
            }

            $now = date('Y-m-d H:i:s');
            $officerCode = 'OFF-' . strtoupper(bin2hex(random_bytes(3)));
            $avatar = strtoupper(substr($name, 0, 1));
            $hash = password_hash($password, PASSWORD_BCRYPT);

            $pdo->beginTransaction();
            try {
                $pdo->prepare("
                    INSERT INTO users (name, email, username, password, role, avatar, department, phone, location, account_status, created_at)
                    VALUES (?, ?, ?, ?, 'officer', ?, ?, ?, ?, 'active', ?)
                ")->execute([$name, $email, $officerCode, $hash, $avatar, $department, $phone ?: null, $serviceArea, $now]);
                $newUserId = (int)$pdo->lastInsertId();

                $pdo->prepare("
                    INSERT INTO officers (user_id, officer_code, designation, department, service_area, availability, max_active_cases, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'available', ?, ?, ?)
                ")->execute([$newUserId, $officerCode, $designation, $department, $serviceArea, $maxCases, $now, $now]);
                $newOfficerId = (int)$pdo->lastInsertId();

                $pdo->prepare("
                    INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                    VALUES (?, ?, 'OFFICER_CREATED', 'officer', ?, NULL, ?, ?, ?, ?)
                ")->execute([(int)$admin['id'], $admin['name'], $officerCode, $email, "Created officer {$name} ({$designation})", fg_client_ip(), $now]);

                $pdo->commit();
                echo json_encode([
                    'success' => true,
                    'message' => "Officer {$name} ({$officerCode}) created successfully.",
                    'data'    => ['officer_id' => $newOfficerId, 'officer_code' => $officerCode],
                ]);
                exit;
            } catch (Throwable $e) {
                $pdo->rollBack();
                throw $e;
            }
        }

        if ($action === 'save_settings') {
            $allowedKeys = [
                'smtp_host', 'smtp_port', 'smtp_user', 'smtp_pass', 'smtp_from_email',
                'resend_api_key', 'otp_from_email',
                'twilio_account_sid', 'twilio_auth_token', 'twilio_from_number', 'fast2sms_api_key',
                'google_client_id', 'google_client_secret', 'gemini_api_key', 'virustotal_api_key', 'safe_browsing_api_key',
            ];
            if (array_key_exists('google_client_id', $input)) {
                $cid = trim((string)$input['google_client_id']);
                if ($cid !== '' && !isValidGoogleClientId($cid)) {
                    http_response_code(400);
                    echo json_encode([
                        'success' => false,
                        'error'   => 'Invalid Google OAuth Client ID. It must end with .apps.googleusercontent.com from Google Cloud Console (never an email address).'
                    ]);
                    exit;
                }
            }
            $updated = [];
            foreach ($allowedKeys as $key) {
                if (!array_key_exists($key, $input)) {
                    continue;
                }
                $val = trim((string)$input[$key]);
                // Keep existing secret if blank placeholder submitted for sensitive keys
                if ($val === '' && in_array($key, SENSITIVE_APP_SETTING_KEYS, true)) {
                    continue;
                }
                setAppSetting($pdo, $key, $val);
                $updated[] = $key;
            }

            $pdo->prepare("
                INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                VALUES (?, ?, 'SETTINGS_UPDATED', 'app_settings', 'system', NULL, ?, ?, ?, ?)
            ")->execute([
                (int)$admin['id'],
                $admin['name'],
                implode(', ', $updated) ?: 'no-changes',
                'Administrator updated authorized system configuration.',
                fg_client_ip(),
                date('Y-m-d H:i:s'),
            ]);

            echo json_encode([
                'success' => true,
                'message' => 'System settings saved securely.',
                'updated' => $updated,
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Unsupported action.']);
        exit;
    }

    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed.']);
} catch (RuntimeException $e) {
    $code = $e->getCode();
    http_response_code(($code >= 400 && $code < 500) ? $code : 400);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
}
