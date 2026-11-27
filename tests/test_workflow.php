<?php
/**
 * FraudGuard - End-to-End Citizen-Officer Assignment Workflow & RBAC Test Suite
 * Run via CLI: php tests/test_workflow.php
 */

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit("Run via CLI: php tests/test_workflow.php\n");
}

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/constants.php';
require_once __DIR__ . '/../auth/auth.php';
require_once __DIR__ . '/../includes/WorkflowService.php';

$passed = 0;
$failed = 0;

function wfAssert(bool $cond, string $label): void {
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

echo "=== FraudGuard Citizen-Officer Assignment Workflow Test Suite ===\n";

$pdo = getDB();
initUsersTable($pdo);
$wf = new WorkflowService($pdo);

// 1. Role Normalization & Redirect Mapping
wfAssert(normalizeUserRole('admin') === 'admin', 'RBAC: admin role preserved');
wfAssert(normalizeUserRole('officer') === 'officer', 'RBAC: officer role preserved');
wfAssert(normalizeUserRole('user') === 'citizen', 'RBAC: legacy user role normalized to citizen');
wfAssert(getDashboardUrlForRole('admin') === 'dashboard.php', 'Routing: admin -> dashboard.php');
wfAssert(getDashboardUrlForRole('officer') === 'officer-dashboard.php', 'Routing: officer -> officer-dashboard.php');
wfAssert(getDashboardUrlForRole('citizen') === 'citizen-dashboard.php', 'Routing: citizen -> citizen-dashboard.php');

// Track synthetic IDs for cleanup
$createdUserIds = [];
$createdIncidentIds = [];
$createdOfficerUserIds = [];
$createdOfficerIds = [];

try {
    // 2. Fixed Admin Login + Real-Email Registration Checks
    $adminRes = loginUser('mangesh@fraudguard.in', 'Mangesh@2026');
    wfAssert($adminRes['success'] && ($adminRes['user']['role'] ?? '') === 'admin', 'Auth: fixed admin login succeeds with role admin (Mangesh Sir)');
    $adminUser = $adminRes['user'];

    $badReg = registerUser('Dummy Test', 'dummy@example.com', 'TestPass@123', '+91 9811122233', 'Pune');
    wfAssert(!$badReg['success'], 'Real-Email Guardrail: rejects dummy @example.com citizen registration');

    // 3. New Citizen Registration (with real domain) + Admin Notification
    $uniqueEmail = 'test.citizen.' . bin2hex(random_bytes(4)) . '@gmail.com';
    $regRes = registerUser('Test Workflow Citizen', $uniqueEmail, 'TestPass@123', '+91 9811122233', 'Pune, Maharashtra');
    wfAssert($regRes['success'] && ($regRes['user']['role'] ?? '') === 'citizen', 'Citizen Registration: creates citizen role');
    $citizenUser = $regRes['user'];
    $createdUserIds[] = (int)$citizenUser['id'];

    $adminNotifCheck = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND notification_type = 'NEW_CITIZEN_REGISTERED' AND message LIKE ?");
    $adminNotifCheck->execute([(int)$adminUser['id'], '%' . $uniqueEmail . '%']);
    wfAssert((int)$adminNotifCheck->fetchColumn() >= 1, 'Notification: admin notified on new citizen registration');

    // Prepare 2 temporary synthetic Officers A & B, plus 1 unavailable officer C
    $offAEmail = 'temp.officera.' . bin2hex(random_bytes(3)) . '@gmail.com';
    $offAUserName = 'TEST-OFFA-' . strtoupper(bin2hex(random_bytes(3)));
    $pdo->prepare("INSERT INTO users (name, email, username, password, role, phone, location, account_status, created_at) VALUES (?, ?, ?, ?, 'officer', ?, 'Mumbai', 'active', ?)")
        ->execute(['Officer Temp A', $offAEmail, $offAUserName, password_hash('Officer@1234', PASSWORD_BCRYPT), '+91 9000011110', date('Y-m-d H:i:s')]);
    $offAUserId = (int)$pdo->lastInsertId();
    $createdOfficerUserIds[] = $offAUserId;
    $pdo->prepare("INSERT INTO officers (user_id, officer_code, designation, department, service_area, availability, max_active_cases, created_at, updated_at) VALUES (?, ?, 'Inspector', 'Test Cell', 'Mumbai', 'available', 10, ?, ?)")
        ->execute([$offAUserId, $offAUserName, date('Y-m-d H:i:s'), date('Y-m-d H:i:s')]);
    $offAOfficerId = (int)$pdo->lastInsertId();
    $createdOfficerIds[] = $offAOfficerId;
    $officerA = ['officer_id' => $offAOfficerId, 'user_id' => $offAUserId];

    $offRes = loginUser($offAEmail, 'Officer@1234');
    wfAssert($offRes['success'] && ($offRes['user']['role'] ?? '') === 'officer', 'Auth: investigator account logs in as role officer');

    $offBEmail = 'temp.officer.' . bin2hex(random_bytes(3)) . '@gmail.com';
    $offBUserName = 'TEST-OFFB-' . strtoupper(bin2hex(random_bytes(3)));
    $pdo->prepare("INSERT INTO users (name, email, username, password, role, phone, location, account_status, created_at) VALUES (?, ?, ?, ?, 'officer', ?, 'Mumbai', 'active', ?)")
        ->execute(['Officer Temp B', $offBEmail, $offBUserName, password_hash('Officer@1234', PASSWORD_BCRYPT), '+91 9000022222', date('Y-m-d H:i:s')]);
    $offBUserId = (int)$pdo->lastInsertId();
    $createdOfficerUserIds[] = $offBUserId;
    $pdo->prepare("INSERT INTO officers (user_id, officer_code, designation, department, service_area, availability, max_active_cases, created_at, updated_at) VALUES (?, ?, 'Sub-Inspector', 'Test Cell', 'Mumbai', 'available', 10, ?, ?)")
        ->execute([$offBUserId, 'OFF-TMPB-' . random_int(100, 999), date('Y-m-d H:i:s'), date('Y-m-d H:i:s')]);
    $offBOfficerId = (int)$pdo->lastInsertId();
    $createdOfficerIds[] = $offBOfficerId;
    $officerB = ['officer_id' => $offBOfficerId, 'user_id' => $offBUserId];

    $offAUserStmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $offAUserStmt->execute([(int)$officerA['user_id']]);
    $offAUser = $offAUserStmt->fetch();
    $offAUser['role'] = normalizeUserRole($offAUser['role']);

    $offBUserStmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $offBUserStmt->execute([(int)$officerB['user_id']]);
    $offBUser = $offBUserStmt->fetch();
    $offBUser['role'] = normalizeUserRole($offBUser['role']);

    // Create temporary unavailable officer C
    $unavailEmail = 'unavail.' . bin2hex(random_bytes(3)) . '@gmail.com';
    $unavailUsername = 'TEST-OFF-' . strtoupper(bin2hex(random_bytes(3)));
    $pdo->prepare("INSERT INTO users (name, email, username, password, role, phone, location, account_status, created_at) VALUES (?, ?, ?, ?, 'officer', ?, 'Delhi', 'active', ?)")
        ->execute(['Officer Unavailable', $unavailEmail, $unavailUsername, password_hash('Officer@1234', PASSWORD_BCRYPT), '+91 9000011111', date('Y-m-d H:i:s')]);
    $unavailUserId = (int)$pdo->lastInsertId();
    $createdOfficerUserIds[] = $unavailUserId;
    $pdo->prepare("INSERT INTO officers (user_id, officer_code, designation, department, service_area, availability, max_active_cases, created_at, updated_at) VALUES (?, ?, 'Inspector', 'Test Cell', 'Delhi', 'unavailable', 5, ?, ?)")
        ->execute([$unavailUserId, 'OFF-TEST-' . random_int(100, 999), date('Y-m-d H:i:s'), date('Y-m-d H:i:s')]);
    $unavailOfficerId = (int)$pdo->lastInsertId();
    $createdOfficerIds[] = $unavailOfficerId;

    // 4. Create Citizen Fraud Request
    $now = date('Y-m-d H:i:s');
    $refId = generateReferenceId();
    $dueAt = date('Y-m-d H:i:s', strtotime('+24 hours'));
    $pdo->prepare("
        INSERT INTO incidents (
            reference_id, title, category, severity, status, amount_lost, currency,
            incident_date, reporter_name, reporter_email, reporter_phone, is_anonymous,
            suspect_details, description, assigned_investigator, risk_score, ip_address,
            citizen_id, location, due_at, version, created_at, updated_at
        ) VALUES (
            ?, 'Test UPI Refund Phishing Case', 'upi_fraud', 'High', 'New', 25000, 'INR',
            ?, ?, ?, ?, 0,
            'fraud@ybl', 'Citizen lost funds via fake QR code', 'Unassigned', 82, '127.0.0.1',
            ?, 'Pune, Maharashtra', ?, 1, ?, ?
        )
    ")->execute([$refId, $now, $citizenUser['name'], $citizenUser['email'], $citizenUser['phone'], (int)$citizenUser['id'], $dueAt, $now, $now]);
    $reqId = (int)$pdo->lastInsertId();
    $createdIncidentIds[] = $reqId;

    // 5. Assign Officer A
    $assignA = $wf->assignOfficer($reqId, (int)$officerA['officer_id'], $adminUser, 'Contact citizen immediately.', 1);
    wfAssert($assignA['officer_id'] === (int)$officerA['officer_id'] && $assignA['version'] === 2 && !$assignA['is_reassignment'], 'Workflow: Admin assigns request to Officer A cleanly');

    // Check notifications to Officer A and Citizen
    $offANotif = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND related_request_id = ? AND notification_type = 'CASE_ASSIGNED'");
    $offANotif->execute([(int)$officerA['user_id'], $reqId]);
    wfAssert((int)$offANotif->fetchColumn() === 1, 'Notification: Officer A notified of CASE_ASSIGNED');

    $citAssignNotif = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND related_request_id = ? AND notification_type = 'OFFICER_ASSIGNED'");
    $citAssignNotif->execute([(int)$citizenUser['id'], $reqId]);
    wfAssert((int)$citAssignNotif->fetchColumn() === 1, 'Notification: Citizen notified of OFFICER_ASSIGNED');

    // 6. Error Case: Duplicate assignment to same Officer A
    $dupThrown = false;
    try {
        $wf->assignOfficer($reqId, (int)$officerA['officer_id'], $adminUser, 'Dup', 2);
    } catch (RuntimeException $e) {
        $dupThrown = ($e->getCode() === 409);
    }
    wfAssert($dupThrown, 'Guardrail: Duplicate assignment to same Officer rejected with 409');

    // 7. Error Case: Stale optimistic version conflict
    $staleThrown = false;
    try {
        $wf->assignOfficer($reqId, (int)$officerB['officer_id'], $adminUser, 'Stale', 1);
    } catch (RuntimeException $e) {
        $staleThrown = ($e->getCode() === 409);
    }
    wfAssert($staleThrown, 'Guardrail: Stale version optimistic concurrency conflict rejected with 409');

    // 8. Error Case: Unavailable officer assignment
    $unavailThrown = false;
    try {
        $wf->assignOfficer($reqId, $unavailOfficerId, $adminUser, 'Unavailable check', 2);
    } catch (RuntimeException $e) {
        $unavailThrown = ($e->getCode() === 409);
    }
    wfAssert($unavailThrown, 'Guardrail: Unavailable officer assignment rejected with 409');

    // 9. Reassign from Officer A -> Officer B
    $reassignB = $wf->assignOfficer($reqId, (int)$officerB['officer_id'], $adminUser, 'Escalated to Officer B', 2);
    wfAssert($reassignB['is_reassignment'] === true && $reassignB['officer_id'] === (int)$officerB['officer_id'], 'Workflow: Admin reassigns request to Officer B');

    $histCount = $pdo->prepare("SELECT COUNT(*) FROM request_assignments WHERE request_id = ?");
    $histCount->execute([$reqId]);
    wfAssert((int)$histCount->fetchColumn() === 2, 'Audit: Assignment history retains previous and new officer rows');

    // 10. Error Case: Unauthorized Officer A attempt after reassignment
    $unauthOffThrown = false;
    try {
        $wf->officerUpdateRequest($reqId, $offAUser, 'accept', 'Under Investigation', 'Trying unauthorized update');
    } catch (RuntimeException $e) {
        $unauthOffThrown = ($e->getCode() === 403);
    }
    wfAssert($unauthOffThrown, 'RBAC Guardrail: Officer A blocked with 403 after reassignment');

    // 11. Officer B accepts assignment -> updates progress -> completes request
    $acceptRes = $wf->officerUpdateRequest($reqId, $offBUser, 'accept', 'Under Investigation', 'Accepted and contacted citizen.');
    wfAssert($acceptRes['new_status'] === 'Under Investigation', 'Workflow: Officer B accepts request (Under Investigation)');

    $progRes = $wf->officerUpdateRequest($reqId, $offBUser, 'update', 'Pending Action', 'Bank freeze initiated; awaiting UTR confirmation.');
    wfAssert($progRes['new_status'] === 'Pending Action', 'Workflow: Officer B updates progress (Pending Action)');

    $completeRes = $wf->officerUpdateRequest($reqId, $offBUser, 'complete', 'Resolved', 'Case concluded and funds liened.', 'Fraudulent UPI ID blocked and lien acknowledged under NCRP ticket.');
    wfAssert($completeRes['new_status'] === 'Resolved', 'Workflow: Officer B completes request with final resolution report');

    // Verify Citizen received completion notification
    $citDoneNotif = $pdo->prepare("SELECT COUNT(*) FROM notifications WHERE recipient_id = ? AND related_request_id = ? AND notification_type = 'REQUEST_COMPLETED'");
    $citDoneNotif->execute([(int)$citizenUser['id'], $reqId]);
    wfAssert((int)$citDoneNotif->fetchColumn() === 1, 'Notification: Citizen notified of REQUEST_COMPLETED');

    // 12. Error Case: Assigning completed request blocked
    $closedThrown = false;
    try {
        $wf->assignOfficer($reqId, (int)$officerA['officer_id'], $adminUser, 'Reopen?');
    } catch (RuntimeException $e) {
        $closedThrown = ($e->getCode() === 409);
    }
    wfAssert($closedThrown, 'Guardrail: Assigning an already completed/resolved request rejected with 409');

    // 13. Overdue SLA detection check
    $overdueRef = generateReferenceId();
    $pastDue = date('Y-m-d H:i:s', strtotime('-3 hours'));
    $pdo->prepare("
        INSERT INTO incidents (
            reference_id, title, category, severity, status, amount_lost, currency,
            incident_date, reporter_name, reporter_email, is_anonymous, description,
            assigned_investigator, risk_score, ip_address, citizen_id, location, due_at, version, created_at, updated_at
        ) VALUES (
            ?, 'Test Overdue SLA Check', 'phishing', 'High', 'New', 5000, 'INR',
            ?, 'SLA Test Citizen', ?, 0, 'Overdue test description',
            'Unassigned', 65, '127.0.0.1', ?, 'Mumbai', ?, 1, ?, ?
        )
    ")->execute([$overdueRef, $now, $citizenUser['email'], (int)$citizenUser['id'], $pastDue, $now, $now]);
    $overdueReqId = (int)$pdo->lastInsertId();
    $createdIncidentIds[] = $overdueReqId;

    $overdueTriggered = $wf->checkOverdueAndNotify();
    wfAssert($overdueTriggered >= 1, 'SLA Monitor: Detects overdue active request and notifies admins');

} finally {
    // Cleanup synthetic test records so default SQLite database stays spotless
    foreach ($createdIncidentIds as $iid) {
        $pdo->prepare("DELETE FROM notifications WHERE related_request_id = ?")->execute([$iid]);
        $pdo->prepare("DELETE FROM request_status_history WHERE request_id = ?")->execute([$iid]);
        $pdo->prepare("DELETE FROM request_assignments WHERE request_id = ?")->execute([$iid]);
        $pdo->prepare("DELETE FROM incident_timeline WHERE incident_id = ?")->execute([$iid]);
        $pdo->prepare("DELETE FROM incidents WHERE id = ?")->execute([$iid]);
    }
    foreach ($createdUserIds as $uid) {
        $pdo->prepare("DELETE FROM notifications WHERE recipient_id = ?")->execute([$uid]);
        $pdo->prepare("DELETE FROM notifications WHERE message LIKE ?")->execute(['%test.citizen.%@gmail.com%']);
        $pdo->prepare("DELETE FROM user_sessions WHERE user_id = ?")->execute([$uid]);
        $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([$uid]);
    }
    foreach ($createdOfficerIds as $oid) {
        $pdo->prepare("DELETE FROM officers WHERE id = ?")->execute([$oid]);
    }
    foreach ($createdOfficerUserIds as $ouid) {
        $pdo->prepare("DELETE FROM notifications WHERE recipient_id = ?")->execute([$ouid]);
        $pdo->prepare("DELETE FROM user_sessions WHERE user_id = ?")->execute([$ouid]);
        $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([$ouid]);
    }
    $pdo->prepare("DELETE FROM admin_audit_logs WHERE target_id IN ('" . implode("','", $createdIncidentIds) . "')")->execute();
}

echo "\nWorkflow Summary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
