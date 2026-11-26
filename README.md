# 🛡️ FraudGuard Sentinel — Digital Fraud Reporting, Detection Centre & SOC Incident Monitoring Platform

**FraudGuard Sentinel** is a full-stack cybersecurity engineering platform built on **PHP 8+**, **PDO (SQLite & MySQL/MariaDB)**, **HTML5**, **CSS3**, **Bootstrap 5.3**, **JavaScript (ES6)**, and **Chart.js**.

It preserves the complete original **Digital Fraud Reporting & Real-Time SOC Incident Monitoring Console** while adding an integrated **Fraud Detection Centre** powered by a unified **Central Fraud Risk Analysis Engine**.

---

## 🌟 Core Modules & Capabilities

### Existing Preserved Platform
- **Incident Reporting & Intake Portal (`index.php`, `api/incidents.php`)**: Multi-vector Indian cyber-fraud reporting with automatic 0–100 risk scoring, anonymous mode, SLA tracking, and unique Case Reference IDs (`FRD-YYYY-XXXXXX`).
- **Central Admin Management & Assignment Console (`dashboard.php`, `api/admin_management.php`, `api/stream.php`)**: Simplified Admin control center featuring 9 real-time KPIs, citizen/officer directories, atomic Citizen–Officer request assignment/reassignment, optimistic concurrency locking, Chart.js analytics, and CSV export.
- **Assigned Officer Workspace (`officer-dashboard.php`, `api/officer_requests.php`)**: Role-isolated workspace for Officers to manage availability, accept assigned cases, upload supporting evidence, post investigation updates, and submit final resolution reports.
- **Citizen Request & Tracking Portal (`citizen-dashboard.php`, `api/citizen_requests.php`)**: Role-isolated Citizen portal displaying submitted requests, assigned Officer details, chronological status history, resolution reports, and live notifications.
- **Public Case Tracker (`track.php`)**: Docket lookup by Reference ID and chronological timeline logs.
- **Threat Analytics (`analytics.php`, `api/stats.php`)**: Financial exposure (₹) and severity breakdown charts.
- **Role-Based Authentication (`login.php`, `admin-login.php`, `auth/auth.php`)**: Bcrypt hashing, session protection, and strict server-side RBAC for `admin`, `officer`, and `citizen`.

### Fraud Detection Centre (`fraud-detection.php`)
1. **Automatic Gmail Scam Detection (`email-guard.php`, `api/gmail_oauth.php`, `api/gmail_scan.php`, `api/gmail_pubsub.php`)**
   - Connects via **Google OAuth 2.0** (`gmail.readonly` minimum scope) with server-side encrypted tokens (`AES-256-GCM`).
   - Supports scanning latest emails, unread-only, date ranges, specific senders, selective email picking, and pagination.
   - Optional automatic monitoring via **Gmail API `watch()` + Google Cloud Pub/Sub**.
2. **Manual Email & `.eml` Investigation (`email-guard.php`, `api/detection_scan.php`)**
   - Uses the exact same `EmailAnalyzer` engine as Gmail scanning; supports pasting text/headers or uploading `.eml` files safely without executing attachments.
3. **QR Code Fraud Detection (`qr-scanner.php`)**
   - Image upload + preview and live camera scanning via `jsQR`.
   - Routes `upi://pay` QRs to `UPIAnalyzer` and URLs to `URLAnalyzer` without ever auto-opening links.
4. **URL & Website Fraud Detection (`url-checker.php`, `includes/engine/URLAnalyzer.php`)**
   - Checks syntax, lookalike brand domains, IDN/punycode, raw IPs, shorteners, unusual ports, and HTTPS status (explicitly noting HTTPS does not prove legitimacy).
   - **SSRF-safe** server-side redirect chain inspector (blocks private, loopback, link-local, and reserved IPs on every hop).
   - Configurable **VirusTotal** & **Google Safe Browsing** API integrations with caching.
5. **Fraudulent Phone & UPI Detection (`phone-upi-checker.php`, `PhoneAnalyzer.php`, `UPIAnalyzer.php`)**
   - Validates Indian `+91` / E.164 phone numbers and VPA (`handle@psp`) syntax, queries `fraud_indicators` & `indicator_reports`, distinguishing clean, pending, multiple, admin-verified, and disputed complaints.
6. **Image & Fake Payment Screenshot Analysis (`image-analyzer.php`, `ImageAnalyzer.php`)**
   - Secure upload, extracts UTR/Transaction IDs, UPI IDs, amounts, and dates via **Tesseract OCR** (server CLI or browser `Tesseract.js`), inspects EXIF metadata, checks field inconsistencies, and cross-checks extracted UPI/phone indicators.
7. **Central Fraud Risk Analysis Engine (`includes/engine/`)**
   - Modular services: `FraudDetectionEngine`, `EmailAnalyzer`, `QRAnalyzer`, `URLAnalyzer`, `PhoneAnalyzer`, `UPIAnalyzer`, `ImageAnalyzer`, `RiskScoringService`, `ThreatIntelligenceService`, `DetectionResultService`.
8. **Detection History & 1-Click Report Conversion (`detection-history.php`)**
   - Search, filter, inspect evidence, delete eligible scans, and escalate via **`REPORT THIS SUSPICIOUS ACTIVITY`** directly into `index.php?from_detection={id}#report-section` without duplicating records.
9. **Admin Threat Intelligence Dashboard (`admin-threat-intel.php`, `api/admin_threat_intel.php`)**
   - Real DB-driven detection metrics and Admin-only verification queue (`Verify`, `Pending`, `Dispute`) with immutable `admin_audit_logs`.

---

## 🗄️ Database & Migrations

- **SQLite (Default Zero-Config)**: Tables auto-initialize in `database/fraud_sentinel.sqlite` via `config/database.php` and `includes/migrations.php`.
- **MySQL / MariaDB**:
  1. Import original schema: `database/schema.sql`
  2. Apply the upgrades: `database/migrations/002_fraud_detection_upgrade.sql` and `database/migrations/003_citizen_officer_workflow.sql`
  3. Set `DB_DRIVER=mysql` (or configure `config/database.php`).

---

## ⚙️ Installation & Local Execution

### 1. Prerequisites
- **PHP 8.1+** with extensions: `pdo_sqlite` (or `pdo_mysql`), `curl`, `openssl`, `mbstring`, `json`, `session`.
- *(Optional)* **Composer** (`composer install` for `google/apiclient`, `giggsey/libphonenumber-for-php`, `khanamiryan/qrcode-detector-decoder`).
- *(Optional)* **Tesseract OCR** binary for server-side screenshot OCR (otherwise browser `Tesseract.js` is used automatically).

### 2. Run Locally
```powershell
php -S 127.0.0.1:8000
```
Or launch via `start.bat` / `start.ps1` / `Dockerfile`.

### 3. Default Evaluation Credentials
- **SOC Admin (`admin-login.php`)**: `ADMIN-SOC-01` (or `admin@fraudguard.in`) / `Admin@FraudGuard#2026`
- **Officer (`login.php`)**: `investigator@fraudguard.in` / `User@1234` (or `officer.arun@fraudguard.in` / `Officer@1234`, `officer.kavita@fraudguard.in` / `Officer@1234`)
- **Citizen (`login.php`)**: `citizen@fraudguard.in` / `Citizen@1234` (or `sunita.citizen@fraudguard.in` / `Citizen@1234`, or register a new Citizen account)

---

## 🔑 API & Google Cloud / Gmail OAuth Setup

Configure keys via environment variables (see `.env.example`) **or** log in as **SOC Admin** and open **Detection Centre → Automatic Gmail → Admin API Keys & OAuth Setup** (keys are encrypted with AES-256-GCM in `app_settings`):

1. **Google OAuth 2.0 & Gmail API**:
   - Create a project in [Google Cloud Console](https://console.cloud.google.com/) and enable **Gmail API**.
   - Configure **OAuth Consent Screen** (External), add scope `https://www.googleapis.com/auth/gmail.readonly`, and add your Gmail address under **Test users** (production public rollout requires Google's restricted-scope verification & security assessment).
   - Create **OAuth Client ID (Web Application)** and add Authorized Redirect URI:
     `http://127.0.0.1:8000/api/gmail_oauth.php?action=callback`
2. **Gmail Pub/Sub Automatic Monitoring (Optional)**:
   - Create a Cloud Pub/Sub topic + push subscription pointing to `https://your-domain/api/gmail_pubsub.php?token=YOUR_TOKEN`.
   - Grant `gmail-api-push@system.gserviceaccount.com` the **Pub/Sub Publisher** role on the topic.
   - If Pub/Sub is unavailable on localhost, enable **Cron Polling Fallback** and schedule:
     `php cron/gmail_poll.php` every 5 minutes.
3. **Optional Threat Intel & AI Keys**:
   - `VIRUSTOTAL_API_KEY`: VirusTotal v3 URL reputation lookup.
   - `GOOGLE_SAFE_BROWSING_KEY`: Google Safe Browsing v4 threat lookup.
   - `GEMINI_API_KEY`: Optional Gemini AI secondary email analysis.

---

## 🧪 Running Tests

Execute the CLI test suite (covers SSRF guards, encryption, Email, URL, QR, Phone, UPI, and History conversion):
```bash
php tests/run_tests.php
```

---

## ⚠️ Known Limitations & External Dependencies
- Live Gmail inbox scanning requires Google OAuth Client ID/Secret and an authorized test user (or Google restricted-scope app verification for public users).
- Pub/Sub push notifications require a public HTTPS webhook endpoint; localhost environments should use the included `cron/gmail_poll.php` polling fallback.
- VirusTotal and Google Safe Browsing external reputation lookups require their respective API keys; when unconfigured, FraudGuard clearly marks external checks as `not_configured` while executing all local heuristics.
- Server-side OCR requires Tesseract OCR installed on the host; otherwise browser-side `Tesseract.js` performs OCR during upload.
