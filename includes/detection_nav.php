<?php
/**
 * Shared Sub-Navigation Bar for Fraud Detection Centre Pages
 */
$curr = basename($_SERVER['PHP_SELF'] ?? '');
$userNav = currentUser();
$isAdminNav = $userNav && (($userNav['role'] ?? '') === 'admin');
$navItems = [
    ['file' => 'fraud-detection.php',   'icon' => 'bi-grid-1x2',            'label' => 'Detection Hub'],
    ['file' => 'email-guard.php',       'icon' => 'bi-envelope-exclamation','label' => 'Gmail & Email'],
    ['file' => 'qr-scanner.php',        'icon' => 'bi-qr-code-scan',        'label' => 'QR Scanner'],
    ['file' => 'url-checker.php',       'icon' => 'bi-link-45deg',          'label' => 'URL Inspector'],
    ['file' => 'phone-upi-checker.php', 'icon' => 'bi-telephone-x',         'label' => 'Phone & UPI'],
    ['file' => 'image-analyzer.php',    'icon' => 'bi-image',               'label' => 'Screenshot OCR'],
    ['file' => 'detection-history.php', 'icon' => 'bi-clock-history',       'label' => 'History'],
];
if ($isAdminNav) {
    $navItems[] = ['file' => 'admin-threat-intel.php', 'icon' => 'bi-shield-lock-fill', 'label' => 'Admin Threat Intel'];
}
?>
<div class="border-bottom" style="background: #FFFFFF; border-color: var(--fg-border) !important;">
    <div class="container-fluid px-lg-4">
        <div class="d-flex align-items-center gap-2 overflow-auto py-2" style="scrollbar-width: thin;">
            <span class="badge badge-status-neutral me-1 text-uppercase" style="font-size: 0.7rem; letter-spacing: 0.05em;">
                <i class="bi bi-shield-shaded text-success me-1"></i>Fraud Detection Centre
            </span>
            <?php foreach ($navItems as $item):
                $active = ($curr === $item['file']);
            ?>
                <a href="<?= $item['file'] ?>"
                   class="btn btn-sm text-nowrap <?= $active ? 'btn-fg-navy shadow-sm' : 'btn-light border' ?>"
                   style="font-size: 0.82rem; padding: 0.36rem 0.82rem; border-radius: 999px; transition: all 0.2s ease;">
                    <i class="bi <?= $item['icon'] ?> me-1"></i><?= $item['label'] ?>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
</div>
