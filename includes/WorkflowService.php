<?php
/**
 * FraudGuard - Centralized Citizen-Officer Assignment, Progress & Notification Service
 * Single source of truth connecting Admin, Officer, and Citizen dashboards.
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/constants.php';
require_once __DIR__ . '/security.php';

class WorkflowService {
    private PDO $pdo;

    public function __construct(?PDO $pdo = null) {
        $this->pdo = $pdo ?? getDB();
    }

    /**
     * Send a database-backed notification to a specific user
     */
    public function notifyUser(int $recipientId, string $type, string $title, string $message, ?int $requestId = null, ?string $refId = null): void {
        $this->pdo->prepare("
            INSERT INTO notifications (recipient_id, notification_type, title, message, related_request_id, related_reference_id, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP)
        ")->execute([$recipientId, $type, $title, $message, $requestId, $refId]);
    }

    /**
     * Notify all active administrators
     */
    public function notifyAdmins(string $type, string $title, string $message, ?int $requestId = null, ?string $refId = null): void {
        $adminIds = $this->pdo->query("SELECT id FROM users WHERE role = 'admin' AND account_status = 'active'")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($adminIds as $aid) {
            $this->notifyUser((int)$aid, $type, $title, $message, $requestId, $refId);
        }
    }

    /**
     * Detect overdue open requests (> 48h or past due_at) and notify admins once per request
     */
    public function checkOverdueAndNotify(): int {
        $now = date('Y-m-d H:i:s');
        $cutoff = date('Y-m-d H:i:s', strtotime('-48 hours'));

        $stmt = $this->pdo->prepare("
            SELECT id, reference_id, title, created_at, due_at
            FROM incidents
            WHERE status NOT IN ('Resolved', 'False Positive')
              AND (
                    (due_at IS NOT NULL AND due_at < ?)
                 OR (due_at IS NULL AND created_at < ?)
              )
        ");
        $stmt->execute([$now, $cutoff]);
        $overdueRows = $stmt->fetchAll();

        $notified = 0;
        foreach ($overdueRows as $row) {
            $chk = $this->pdo->prepare("
                SELECT id FROM notifications
                WHERE notification_type = 'REQUEST_OVERDUE' AND related_request_id = ?
                LIMIT 1
            ");
            $chk->execute([$row['id']]);
            if (!$chk->fetch()) {
                $this->notifyAdmins(
                    'REQUEST_OVERDUE',
                    "Overdue Request: {$row['reference_id']}",
                    "Request '{$row['title']}' ({$row['reference_id']}) is past its target resolution window and requires immediate attention.",
                    (int)$row['id'],
                    $row['reference_id']
                );
                $notified++;
            }
        }
        return $notified;
    }

    /**
     * Get Officer profile row by user_id
     */
    public function getOfficerByUserId(int $userId): ?array {
        $stmt = $this->pdo->prepare("
            SELECT o.*, o.id AS officer_id, u.name, u.email, u.username, u.phone, u.account_status
            FROM officers o
            JOIN users u ON u.id = o.user_id
            WHERE o.user_id = ? LIMIT 1
        ");
        $stmt->execute([$userId]);
        return $stmt->fetch() ?: null;
    }

    /**
     * List all registered officers with live active workload counts
     */
    public function listOfficersWithWorkload(string $search = ''): array {
        $where = ["u.role = 'officer'"];
        $params = [];
        if ($search !== '') {
            $where[] = "(u.name LIKE :s1 OR o.officer_code LIKE :s2 OR o.department LIKE :s3 OR o.service_area LIKE :s4)";
            $params['s1'] = "%{$search}%";
            $params['s2'] = "%{$search}%";
            $params['s3'] = "%{$search}%";
            $params['s4'] = "%{$search}%";
        }
        $wc = 'WHERE ' . implode(' AND ', $where);

        $stmt = $this->pdo->prepare("
            SELECT
                o.id AS officer_id,
                o.user_id,
                o.officer_code,
                o.designation,
                o.department,
                o.service_area,
                o.availability,
                o.max_active_cases,
                u.name,
                u.email,
                u.phone,
                u.account_status,
                (
                    SELECT COUNT(*) FROM request_assignments ra
                    JOIN incidents i ON i.id = ra.request_id
                    WHERE ra.officer_id = o.id AND ra.is_active = 1
                      AND i.status NOT IN ('Resolved', 'False Positive')
                ) AS active_workload,
                (
                    SELECT COUNT(*) FROM request_assignments ra
                    WHERE ra.officer_id = o.id
                ) AS total_assigned_ever
            FROM officers o
            JOIN users u ON u.id = o.user_id
            {$wc}
            ORDER BY
                CASE o.availability WHEN 'available' THEN 1 WHEN 'busy' THEN 2 ELSE 3 END,
                active_workload ASC,
                u.name ASC
        ");
        $stmt->execute($params);
        return $stmt->fetchAll();
    }

    /**
     * Step 4-6: Assign or Reassign an Officer to a Citizen Request (Atomic Transaction + Optimistic Concurrency)
     */
    public function assignOfficer(
        int $requestId,
        int $officerId,
        array $adminUser,
        string $instructions = '',
        ?int $expectedVersion = null
    ): array {
        $this->pdo->beginTransaction();
        try {
            // 1. Load request
            $reqStmt = $this->pdo->prepare("SELECT * FROM incidents WHERE id = ? LIMIT 1");
            $reqStmt->execute([$requestId]);
            $request = $reqStmt->fetch();
            if (!$request) {
                throw new RuntimeException('Request not found.', 404);
            }

            if (in_array($request['status'], ['Resolved', 'False Positive'], true)) {
                throw new RuntimeException("Cannot assign an officer: request {$request['reference_id']} is already closed ({$request['status']}).", 409);
            }

            if ($expectedVersion !== null && (int)$request['version'] !== $expectedVersion) {
                throw new RuntimeException('Conflict detected: another administrator modified this request. Please refresh and try again.', 409);
            }

            // 2. Load target officer
            $offStmt = $this->pdo->prepare("
                SELECT o.*, u.name, u.email, u.account_status
                FROM officers o
                JOIN users u ON u.id = o.user_id
                WHERE o.id = ? LIMIT 1
            ");
            $offStmt->execute([$officerId]);
            $officer = $offStmt->fetch();
            if (!$officer) {
                throw new RuntimeException('Selected officer record does not exist.', 404);
            }
            if (($officer['account_status'] ?? 'active') !== 'active') {
                throw new RuntimeException("Officer {$officer['name']} account is inactive.", 400);
            }
            if (($officer['availability'] ?? 'available') === 'unavailable') {
                throw new RuntimeException("Officer {$officer['name']} is currently marked Unavailable and cannot accept new assignments.", 409);
            }

            // 3. Check existing active assignment
            $actStmt = $this->pdo->prepare("
                SELECT ra.*, o.user_id AS prev_officer_user_id, u.name AS prev_officer_name
                FROM request_assignments ra
                JOIN officers o ON o.id = ra.officer_id
                JOIN users u ON u.id = o.user_id
                WHERE ra.request_id = ? AND ra.is_active = 1
                LIMIT 1
            ");
            $actStmt->execute([$requestId]);
            $prevActive = $actStmt->fetch();

            if ($prevActive && (int)$prevActive['officer_id'] === $officerId) {
                throw new RuntimeException("Request {$request['reference_id']} is already actively assigned to {$officer['name']}. Choose a different officer to reassign.", 409);
            }

            $isReassignment = (bool)$prevActive;
            $now = date('Y-m-d H:i:s');
            $adminId = (int)$adminUser['id'];
            $adminName = (string)$adminUser['name'];

            if ($prevActive) {
                $this->pdo->prepare("
                    UPDATE request_assignments
                    SET is_active = 0, assignment_status = 'reassigned'
                    WHERE id = ?
                ")->execute([$prevActive['id']]);
            }

            // 4. Insert new active assignment
            $this->pdo->prepare("
                INSERT INTO request_assignments (
                    request_id, citizen_id, officer_id, assigned_by, assignment_status, instructions, is_active, assigned_at
                ) VALUES (?, ?, ?, ?, 'assigned', ?, 1, ?)
            ")->execute([
                $requestId,
                $request['citizen_id'] ? (int)$request['citizen_id'] : null,
                $officerId,
                $adminId,
                trim($instructions) ?: null,
                $now,
            ]);
            $assignmentId = (int)$this->pdo->lastInsertId();

            // 5. Update master incidents record with optimistic lock
            $prevStatus = $request['status'];
            $newStatus = ($prevStatus === 'New') ? 'Under Investigation' : $prevStatus;
            $dueAt = $request['due_at'] ?: date('Y-m-d H:i:s', strtotime('+48 hours'));

            $upd = $this->pdo->prepare("
                UPDATE incidents
                SET assigned_officer_id = ?,
                    assigned_investigator = ?,
                    status = ?,
                    due_at = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE id = ? AND version = ?
            ");
            $upd->execute([
                $officerId,
                "{$officer['name']} ({$officer['officer_code']})",
                $newStatus,
                $dueAt,
                $now,
                $requestId,
                (int)$request['version'],
            ]);
            if ($upd->rowCount() === 0) {
                throw new RuntimeException('Concurrent modification detected while saving assignment.', 409);
            }

            // 6. Status history + incident timeline + admin audit log
            $remark = $isReassignment
                ? "Reassigned from {$prevActive['prev_officer_name']} to {$officer['name']} ({$officer['designation']})."
                : "Assigned to {$officer['name']} ({$officer['designation']}, {$officer['department']}).";
            if (trim($instructions) !== '') {
                $remark .= " Instructions: " . trim($instructions);
            }

            $this->pdo->prepare("
                INSERT INTO request_status_history (
                    request_id, updated_by, updated_by_name, updated_by_role, previous_status, new_status, remarks, created_at
                ) VALUES (?, ?, ?, 'admin', ?, ?, ?, ?)
            ")->execute([$requestId, $adminId, $adminName, $prevStatus, $newStatus, $remark, $now]);

            $this->pdo->prepare("
                INSERT INTO incident_timeline (incident_id, author, action_type, note, created_at)
                VALUES (?, ?, 'ASSIGNED', ?, ?)
            ")->execute([$requestId, $adminName, $remark, $now]);

            $this->pdo->prepare("
                INSERT INTO admin_audit_logs (admin_user_id, admin_name, action, target_type, target_id, old_value, new_value, note, ip_address, created_at)
                VALUES (?, ?, ?, 'citizen_request', ?, ?, ?, ?, ?, ?)
            ")->execute([
                $adminId,
                $adminName,
                $isReassignment ? 'OFFICER_REASSIGNED' : 'OFFICER_ASSIGNED',
                $request['reference_id'],
                $prevActive['prev_officer_name'] ?? 'Unassigned',
                $officer['name'],
                trim($instructions) ?: 'Assigned via Admin Console',
                fg_client_ip(),
                $now,
            ]);

            // 7. Notifications across Officer, Previous Officer, and Citizen
            $this->notifyUser(
                (int)$officer['user_id'],
                $isReassignment ? 'CASE_REASSIGNED' : 'CASE_ASSIGNED',
                ($isReassignment ? 'Reassigned Case: ' : 'New Assignment: ') . $request['reference_id'],
                "Admin {$adminName} assigned you to '{$request['title']}' ({$request['reference_id']})." . (trim($instructions) ? " Note: " . trim($instructions) : ''),
                $requestId,
                $request['reference_id']
            );

            if ($isReassignment && !empty($prevActive['prev_officer_user_id']) && (int)$prevActive['prev_officer_user_id'] !== (int)$officer['user_id']) {
                $this->notifyUser(
                    (int)$prevActive['prev_officer_user_id'],
                    'CASE_REASSIGNED',
                    "Case Reassigned: {$request['reference_id']}",
                    "Request {$request['reference_id']} has been reassigned to {$officer['name']} by {$adminName}.",
                    $requestId,
                    $request['reference_id']
                );
            }

            if (!empty($request['citizen_id'])) {
                $this->notifyUser(
                    (int)$request['citizen_id'],
                    'OFFICER_ASSIGNED',
                    "Officer Assigned to {$request['reference_id']}",
                    "Your request '{$request['title']}' has been assigned to {$officer['name']} ({$officer['designation']}, {$officer['department']}).",
                    $requestId,
                    $request['reference_id']
                );
            }

            $this->pdo->commit();

            return [
                'assignment_id'   => $assignmentId,
                'request_id'      => $requestId,
                'reference_id'    => $request['reference_id'],
                'officer_id'      => $officerId,
                'officer_name'    => $officer['name'],
                'officer_code'    => $officer['officer_code'],
                'status'          => $newStatus,
                'new_status'      => $newStatus,
                'version'         => ((int)$request['version']) + 1,
                'is_reassignment' => $isReassignment,
                'reassigned'      => $isReassignment,
            ];
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * Officer workflow update: accept assignment, add progress update, or complete with resolution report
     */
    public function officerUpdateRequest(
        int $requestId,
        array $officerUser,
        string $actionType,
        string $newStatus,
        string $remarks,
        ?string $resolutionReport = null,
        ?string $attachmentPath = null
    ): array {
        $officer = $this->getOfficerByUserId((int)$officerUser['id']);
        if (!$officer) {
            throw new RuntimeException('Officer profile not found for your account.', 403);
        }

        $this->pdo->beginTransaction();
        try {
            $reqStmt = $this->pdo->prepare("SELECT * FROM incidents WHERE id = ? LIMIT 1");
            $reqStmt->execute([$requestId]);
            $request = $reqStmt->fetch();
            if (!$request) {
                throw new RuntimeException('Request not found.', 404);
            }

            if ((int)($request['assigned_officer_id'] ?? 0) !== (int)$officer['id']) {
                throw new RuntimeException('Access denied: This request is not assigned to you.', 403);
            }

            if (in_array($request['status'], ['Resolved', 'False Positive'], true)) {
                throw new RuntimeException('This request is already completed and closed.', 409);
            }

            $now = date('Y-m-d H:i:s');
            $prevStatus = $request['status'];

            if ($actionType === 'accept') {
                $this->pdo->prepare("
                    UPDATE request_assignments
                    SET assignment_status = 'accepted', accepted_at = COALESCE(accepted_at, ?)
                    WHERE request_id = ? AND officer_id = ? AND is_active = 1
                ")->execute([$now, $requestId, $officer['id']]);
                $targetStatus = ($prevStatus === 'New') ? 'Under Investigation' : $prevStatus;
                $noteText = $remarks !== '' ? $remarks : "Assignment acknowledged and accepted by {$officer['name']}.";
            } elseif ($actionType === 'complete') {
                $targetStatus = in_array($newStatus, ['Resolved', 'False Positive'], true) ? $newStatus : 'Resolved';
                $resText = trim((string)$resolutionReport) ?: trim($remarks);
                if ($resText === '') {
                    throw new RuntimeException('Please provide a resolution report or completion remarks.', 400);
                }
                $this->pdo->prepare("
                    UPDATE request_assignments
                    SET assignment_status = 'completed', completed_at = ?
                    WHERE request_id = ? AND officer_id = ? AND is_active = 1
                ")->execute([$now, $requestId, $officer['id']]);
                $this->pdo->prepare("
                    UPDATE incidents
                    SET resolution_report = ?
                    WHERE id = ?
                ")->execute([$resText, $requestId]);
                $noteText = "Marked Completed — Resolution: {$resText}";
            } else {
                $allowed = ['Under Investigation', 'Pending Action', 'Escalated'];
                $targetStatus = in_array($newStatus, $allowed, true) ? $newStatus : $prevStatus;
                if ($remarks === '') {
                    throw new RuntimeException('Progress remarks cannot be empty.', 400);
                }
                $noteText = $remarks;
            }

            $this->pdo->prepare("
                UPDATE incidents
                SET status = ?,
                    evidence_attachment = COALESCE(?, evidence_attachment),
                    version = version + 1,
                    updated_at = ?
                WHERE id = ?
            ")->execute([$targetStatus, $attachmentPath, $now, $requestId]);

            $this->pdo->prepare("
                INSERT INTO request_status_history (
                    request_id, updated_by, updated_by_name, updated_by_role, previous_status, new_status, remarks, attachment_path, created_at
                ) VALUES (?, ?, ?, 'officer', ?, ?, ?, ?, ?)
            ")->execute([$requestId, (int)$officerUser['id'], $officerUser['name'], $prevStatus, $targetStatus, $noteText, $attachmentPath, $now]);

            $this->pdo->prepare("
                INSERT INTO incident_timeline (incident_id, author, action_type, note, created_at)
                VALUES (?, ?, ?, ?, ?)
            ")->execute([
                $requestId,
                $officerUser['name'],
                in_array($targetStatus, ['Resolved', 'False Positive'], true) ? 'RESOLVED' : 'STATUS_CHANGE',
                $noteText,
                $now,
            ]);

            // Notify Admins & Citizen
            $isClosed = in_array($targetStatus, ['Resolved', 'False Positive'], true);
            $notifType = $isClosed ? 'REQUEST_COMPLETED' : 'REQUEST_UPDATED';
            $notifTitle = $isClosed
                ? "Completed: {$request['reference_id']}"
                : "Progress Update: {$request['reference_id']}";
            $notifMsg = "Officer {$officerUser['name']} updated {$request['reference_id']} ({$prevStatus} → {$targetStatus}): {$noteText}";

            $this->notifyAdmins($notifType, $notifTitle, $notifMsg, $requestId, $request['reference_id']);

            if (!empty($request['citizen_id'])) {
                $citType = ($targetStatus === 'Pending Action') ? 'INFO_REQUIRED' : $notifType;
                $this->notifyUser((int)$request['citizen_id'], $citType, $notifTitle, $notifMsg, $requestId, $request['reference_id']);
            }

            $this->pdo->commit();
            return [
                'request_id'      => $requestId,
                'reference_id'    => $request['reference_id'],
                'previous_status' => $prevStatus,
                'status'          => $targetStatus,
                'new_status'      => $targetStatus,
                'version'         => ((int)$request['version']) + 1,
            ];
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }
}
