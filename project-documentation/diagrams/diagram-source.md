# FraudGuard URL Fraud Detection System — Mermaid Diagram Source

This file provides editable Mermaid source definitions matching the actual FraudGuard codebase (`project-documentation/diagrams/*.svg` and `*.png`). Removed modules (Email, Phone Number, UPI ID, and QR Code detection) are intentionally excluded.

---

## 01. System Architecture Diagram

```mermaid
flowchart LR
    subgraph Actors["Actors / Clients"]
        C["Citizen User"]
        O["Investigating Officer"]
        A["SOC Administrator"]
    end

    subgraph Frontend["Frontend UI Layer (Bootstrap 5 + JS)"]
        UI1["Public & Quick Verifier (index.php, app.js)"]
        UI2["URL & Detection Centre (url-checker.php, image-analyzer.php, detection-history.php)"]
        UI3["Auth & Incident Portals (login.php, register.php, track.php, dashboards)"]
        UI4["Admin SOC Console (dashboard.php, admin-threat-intel.php)"]
    end

    subgraph Backend["Backend API & Security Gate"]
        AUTH["Auth & RBAC (auth/auth.php, MX email validation)"]
        SEC["Security Guard (security.php: CSRF, Rate Limit, AES-256-GCM, SSRF Block)"]
        API["REST/JSON APIs (detect_url.php, detect_image.php, detection_history.php, report_indicator.php, incidents.php)"]
        WF["WorkflowService (Officer Assignment & SLA)"]
    end

    subgraph Engine["FraudDetectionEngine (includes/engine/)"]
        FACADE["FraudDetectionEngine"]
        URLA["URLAnalyzer (Preprocess, Heuristics, Brand Typosquatting, Safe Redirects)"]
        IMGA["ImageAnalyzer (EXIF + Tesseract OCR)"]
        INTEL["ThreatIntelligenceService"]
        SCORE["RiskScoringService (Correlation Decay & >=75 Intel Floor)"]
        RES["DetectionResultService"]
    end

    subgraph External["External Threat APIs"]
        VT["VirusTotal API v3"]
        GSB["Google Safe Browsing v4 API"]
    end

    subgraph DB["PDO SQLite / MySQL Database"]
        SQL["fraud_sentinel.sqlite (users, officers, detection_history, detection_evidence, fraud_indicators, incidents, api_reputation_cache, app_settings)"]
    end

    C & O & A --> Frontend
    Frontend -->|"HTTPS + CSRF"| API
    API --> AUTH & SEC
    API --> FACADE
    FACADE --> URLA & IMGA
    URLA --> INTEL & SCORE
    URLA -->|"Safe Redirects"| SEC
    INTEL -->|"cURL JSON"| VT & GSB
    URLA --> RES
    RES & WF & AUTH --> SQL
```

---

## 02. Proposed System Diagram

```mermaid
flowchart LR
    U["1. User URL Input\n(url-checker.php / Home UI)"] --> V["2. Validation & Security\n(Login, CSRF, Rate Limit, http/https)"]
    V --> A["3. URL & Feature Analysis\n(IP, Port, @, IDN, Subdomains, 22 TLDs,\n14 Shorteners, Keywords, 19 Brands + Lev=1)"]
    A --> T["4. Threat Intelligence Checking\n(SSRF-Safe Redirects, Local DB,\nVirusTotal v3 & Safe Browsing v4)"]
    T --> E["5. Detection Engine\n(Hybrid Rules + Heuristics + External APIs)"]
    E --> R["6. Risk Classification\n(RiskScoringService 0-100:\nLow / Unverified / Medium / High / Critical)"]
    R --> S["7. Result & Scan History\n(detection_history & detection_evidence)"]
    S --> D["8. Dashboards & SOC Escalation\n(Report Gauge, History & Incidents)"]
```

---

## 03. System Workflow / Process Flowchart

```mermaid
flowchart TD
    START(["Start"]) --> LOGIN{"User Logged In?"}
    LOGIN -- "No" --> REDIR["Redirect to login.php"] --> LOGIN
    LOGIN -- "Yes" --> OPEN["Open Detection Centre\n(url-checker.php)"]
    OPEN --> ENTER["Enter Website URL + Select Options"]
    ENTER --> VALIDIN{"Non-Empty URL\n& Valid CSRF?"}
    VALIDIN -- "No" --> ERR["Return HTTP 400 / 403 Error"]
    VALIDIN -- "Yes" --> API["POST api/detect_url.php\n(Auth + 40 req/60s Rate Limit)"]
    API --> PREP["Preprocess URL\n(Default http://, parse_url, normDomain)"]
    PREP --> SYNTAX{"Valid HTTP/HTTPS\nURL Syntax?"}
    SYNTAX -- "No" --> INC["Inconclusive\n(invalid_input, Score 0)"]
    SYNTAX -- "Yes" --> FEAT["Extract Structural, Lexical\n& Brand Impersonation Features"]
    FEAT --> CHECKS["Community DB + SSRF Redirect Trace\n+ VirusTotal v3 & Safe Browsing v4"]
    CHECKS --> SCORE["Calculate Risk Score (0-100)\n(25% Group Decay, >=75 Intel Floor)"]
    SCORE --> CLASS{"Classify Score\n& Domain Trust"}
    CLASS -- "0-29 & Official Domain" --> SAFE["Low Risk (Safe / Official)"]
    CLASS -- "<30 & Unknown External" --> UNV["Unverified Domain\n(Avoids False Green)"]
    CLASS -- "30-59" --> SUSP["Medium Risk (Suspicious)"]
    CLASS -- "60-100 or VT/GSB/DB Hit" --> MAL["High / Critical (Malicious)"]
    SAFE & UNV & SUSP & MAL & INC --> SAVE["Save in detection_history\n& detection_evidence"]
    SAVE --> SHOW["Display Risk Report on Frontend"] --> END(["End"])
```

---

## 04. Database Design - ER Diagram

```mermaid
erDiagram
    users ||--o| officers : "profile"
    users ||--o{ user_sessions : "logs"
    users ||--o{ notifications : "receives"
    users ||--o{ notification_logs : "audit"
    users ||--o{ admin_audit_logs : "performs"
    users ||--o{ detection_history : "submits"
    users ||--o{ fraud_indicators : "verifies"
    users ||--o{ indicator_reports : "files/reviews"
    users ||--o{ incidents : "reports"

    detection_history ||--o{ detection_evidence : "contains"
    fraud_indicators ||--o{ indicator_reports : "has"
    incidents ||--o{ incident_timeline : "tracks"
    incidents ||--o{ request_status_history : "logs"
    incidents ||--o{ request_assignments : "assigned via"
    officers ||--o{ request_assignments : "handles"

    users {
        int id PK
        varchar name
        varchar email
        varchar username
        varchar password
        varchar role
        varchar account_status
    }
    officers {
        int id PK
        int user_id FK
        varchar officer_code
        varchar availability
        int max_active_cases
    }
    detection_history {
        int id PK
        varchar scan_ref UK
        int user_id FK
        varchar detection_type
        varchar input_summary
        int risk_score
        varchar risk_level
        varchar classification
    }
    detection_evidence {
        int id PK
        int detection_id FK
        varchar category
        varchar severity
        varchar title
        int weight
        varchar source
    }
    fraud_indicators {
        int id PK
        varchar indicator_type
        varchar normalized_value
        varchar verification_status
        int verified_by FK
    }
    api_reputation_cache {
        varchar cache_key PK
        varchar provider
        text response_json
        int expires_at
    }
    app_settings {
        varchar setting_key PK
        text setting_value
    }
    incidents {
        int id PK
        varchar reference_id UK
        int citizen_id FK
        int assigned_officer_id FK
        varchar status
        int version
    }
```

---

## 05. UML Use Case Diagram

```mermaid
flowchart LR
    C(["Citizen User"])
    O(["Investigating Officer"])
    A(["SOC Administrator"])
    EXT(["External Threat APIs\n(VT v3 & GSB v4)"])

    subgraph FraudGuard["FraudGuard Portal"]
        UC1(("Register / Login\n(Real Email MX Check)"))
        UC2(("Inspect Website URL\n(url-checker.php)"))
        UC3(("Trace SSRF-Safe Redirects\n<<include>>"))
        UC4(("Query External APIs\n<<extend>>"))
        UC5(("Analyze Payment Screenshot\n(image-analyzer.php)"))
        UC6(("View Detection History"))
        UC7(("Report Suspicious URL"))
        UC8(("Submit & Track Incident"))
        UC9(("Manage Assigned Cases"))
        UC10(("Assign & Monitor Officers"))
        UC11(("Verify Indicators"))
        UC12(("Configure Encrypted API Keys"))
    end

    C --- UC1 & UC2 & UC5 & UC6 & UC7 & UC8
    O --- UC1 & UC2 & UC9
    A --- UC1 & UC10 & UC11 & UC12
    UC2 -.->|"<<include>>"| UC3
    UC4 -.->|"<<extend>>"| UC2
    UC4 --- EXT
```

---

## 06. UML Activity Diagram (URL Detection)

```mermaid
flowchart TD
    S((Start)) --> A1["Enter URL & Select Options\n(Frontend UI)"]
    A1 --> A2["POST api/detect_url.php\nwith X-CSRF-Token"]
    A2 --> A3["Verify Login, Rate Limit & CSRF"]
    A3 --> D1{"Auth & CSRF\nValid?"}
    D1 -- "No" --> E1["Return HTTP 400/403 Error"]
    D1 -- "Yes" --> A4["Preprocess & Validate URL"]
    A4 --> D2{"HTTP/HTTPS\nSyntax Valid?"}
    D2 -- "No" --> E2["Return Inconclusive (invalid_input)"]
    D2 -- "Yes" --> F1{{"Fork Parallel Analysis"}}
    F1 --> P1["Extract Lexical, Domain\n& Brand Spoofing Features"]
    F1 --> P2["Run SSRF-Safe Redirect Tracer\n(Max 4 Hops)"]
    F1 --> P3["Lookup Community Threat DB"]
    F1 --> P4["Query VT v3 & Safe Browsing v4\n(30m Cache)"]
    P1 & P2 & P3 & P4 --> J1{{"Join Evidence"}}
    J1 --> S1["RiskScoringService::score()\n+ Unverified Domain Rule"]
    S1 --> S2["Persist detection_history\n& detection_evidence"]
    S2 --> R1["Render Report Gauge, Evidence\n& Redirect Chain in Browser"] --> F((End))
```

---

## 07. UML Sequence Diagram

```mermaid
sequenceDiagram
    actor User
    participant UI as Frontend (url-checker.php)
    participant API as API (detect_url.php)
    participant Engine as URLAnalyzer
    participant Intel as ThreatIntelligenceService
    participant Ext as VirusTotal v3 / GSB v4
    participant Scorer as RiskScoringService
    participant DB as SQLite / PDO

    User->>UI: Enter URL & click Investigate
    UI->>API: POST /api/detect_url.php (JSON + X-CSRF-Token)
    API->>API: requireApiLogin() + rateLimit + fg_require_csrf()
    API->>Engine: analyzeUrl(url, userId, true, opts)
    Engine->>Engine: Preprocess & extract lexical/brand features
    Engine->>Intel: lookupIndicator("url", normDomain)
    Intel->>DB: SELECT fraud_indicators & incidents
    DB-->>Intel: Community DB match counts
    opt inspect_redirects = true
        Engine->>Engine: fg_validate_url_for_ssrf() + cURL redirect hops
    end
    opt check_external = true
        Engine->>Intel: checkUrlExternalReputation(url)
        Intel->>DB: Check api_reputation_cache (1800s TTL)
        Intel->>Ext: GET VT v3 / POST Safe Browsing v4
        Ext-->>Intel: Threat verdict JSON
    end
    Engine->>Scorer: score(evidenceItems, true)
    Scorer-->>Engine: risk_score, risk_level (+ Unverified check)
    Engine->>DB: saveDetection() into detection_history & detection_evidence
    Engine-->>API: Structured Analysis Array
    API-->>UI: HTTP 200 JSON Response
    UI-->>User: Render Score Gauge, Findings & Redirect Chain
```

---

## 08. UML Class Diagram

```mermaid
classDiagram
    class FraudDetectionEngine {
        +PDO pdo
        +RiskScoringService scorer
        +ThreatIntelligenceService intel
        +DetectionResultService results
        +URLAnalyzer urlAnalyzer
        +ImageAnalyzer imageAnalyzer
        +analyzeUrl(url, userId, save, options) array
        +analyzeImageUpload(file, userId, save, options) array
    }
    class URLAnalyzer {
        -PDO pdo
        -ThreatIntelligenceService intel
        -RiskScoringService scorer
        +analyze(rawUrl, options) array
        -inspectRedirectsSafely(startUrl, maxHops) array
        -matchesAnyDomain(host, officialDomains) bool
    }
    class ImageAnalyzer {
        -PDO pdo
        -ThreatIntelligenceService intel
        -RiskScoringService scorer
        +analyzeUpload(file, options) array
        +extractPaymentFields(text) array
        -performOcr(filePath, clientOcr) array
    }
    class ThreatIntelligenceService {
        -PDO pdo
        +getSetting(key, envFallback) string
        +setSetting(key, value, encrypt) void
        +lookupIndicator(type, normalizedValue) array
        +checkUrlExternalReputation(url) array
        -checkVirusTotal(url) array
        -checkGoogleSafeBrowsing(url) array
    }
    class RiskScoringService {
        -array thresholds
        +evidence(cat, sev, title, detail, weight, source) array
        +score(evidenceItems, sufficientEvidence) array
        +classifyScore(score) string
    }
    class DetectionResultService {
        -PDO pdo
        +saveDetection(result, userId) array
        +getDetectionByRef(scanRef) array
        +buildPrefillForIncident(refOrId) array
    }

    FraudDetectionEngine *-- URLAnalyzer
    FraudDetectionEngine *-- ImageAnalyzer
    FraudDetectionEngine *-- ThreatIntelligenceService
    FraudDetectionEngine *-- RiskScoringService
    FraudDetectionEngine *-- DetectionResultService
    URLAnalyzer ..> ThreatIntelligenceService
    URLAnalyzer ..> RiskScoringService
    ImageAnalyzer ..> ThreatIntelligenceService
    ImageAnalyzer ..> RiskScoringService
```

---

## 09. DFD Level 0 (Context Diagram)

```mermaid
flowchart LR
    U["Citizen / End User"] -->|"URL, Auth Creds, Incidents"| P0(("0.0 FraudGuard\nURL Detection &\nCase Portal"))
    P0 -->|"Risk Score, Findings, History, Status"| U
    O["Investigating Officer"] -->|"Case Progress & Resolution"| P0
    P0 -->|"Assigned Case Queue & SLA Alerts"| O
    A["SOC Administrator"] -->|"Officer Assignments, Indicator Verdicts, API Keys"| P0
    P0 -->|"Threat Analytics & Audit Logs"| A
    P0 -->|"URL Lookup Payload"| EXT["VirusTotal v3 &\nGoogle Safe Browsing v4"]
    EXT -->|"Malicious / Threat Match JSON"| P0
```

---

## 10. DFD Level 1 (System Data Flow Diagram)

```mermaid
flowchart LR
    C["Citizen User"] -->|Creds| P1["1.0 Auth & RBAC"]
    P1 -->|Verify| D1[("D1 users & officers")]
    C -->|URL| P2["2.0 URL Detection Engine"]
    P2 -->|Norm Domain| P3["3.0 External Intel & Cache"]
    P3 <-->|Cache / Indicators| D3[("D3 fraud_indicators & cache")]
    P3 <-->|"VT v3 & GSB v4"| EXT["External Security APIs"]
    P2 -->|Save Scan| D2[("D2 detection_history & evidence")]
    D2 --> P4["4.0 History & URL Reporting"]
    P4 -->|Report Indicator| D3
    P4 -->|Escalate Prefill| P5["5.0 Incident & Officer Workflow"]
    O["Investigating Officer"] <-->|Assigned Cases| P5
    P5 <--> D4[("D4 incidents & assignments")]
    A["SOC Administrator"] --> P6["6.0 Admin SOC & Settings"]
    P6 --> D5[("D5 app_settings & audit_logs")]
    P6 --> P5
```

---

## 11. DFD Level 2 (URL Detection Process 2.0)

```mermaid
flowchart LR
    UI["Frontend UI"] -->|POST URL| P21["2.1 Auth, Rate Limit & CSRF"]
    P21 -->|Valid Req| P22["2.2 URL Parse & Normalize"]
    P22 -->|Host/Path/Query| P23["2.3 Lexical & Brand Features"]
    P22 -->|HTTP URL| P24["2.4 SSRF Redirect Tracer"]
    P23 -->|Feature Signals| P25["2.5 Threat Intel Evaluation"]
    P24 -->|Final Host| P25
    P25 <--> D3[("D3 fraud_indicators & cache")]
    P25 <--> D5[("D5 app_settings")]
    P25 <--> EXT["VT v3 & GSB v4"]
    P24 & P25 --> P26["2.6 Weighted Risk Scoring"]
    P26 --> P27["2.7 Classify & Persist Result"]
    P27 --> D2[("D2 detection_history & evidence")]
    P27 -->|HTTP 200 JSON| UI
```

---

## 12. Project Development Timeline (Proposed 16-Week BTech Schedule)

> *Note: Because repository commit metadata does not contain a full 16-week project start-to-end history, this Gantt chart documents a proposed development schedule with explicit dependencies and milestones.*

```mermaid
gantt
    title FraudGuard Proposed 16-Week BTech Development Schedule
    dateFormat YYYY-MM-DD
    axisFormat W%W
    section Planning & Research
    1. Requirement Analysis           :p1, 2026-01-05, 14d
    2. System Planning                :p2, after p1, 7d
    3. Literature Survey              :p3, 2026-01-05, 28d
    section Architecture & Schema
    4. System Design                  :p4, after p2, 14d
    5. Database Design                :p5, after p4, 7d
    section Core Implementation
    6. Frontend Development           :p6, after p5, 28d
    7. Backend Development            :p7, after p5, 28d
    8. URL Detection Implementation   :p8, after p5, 28d
    9. API Integration                :p9, after p8, 14d
    section Integration, QA & Release
    10. System Integration            :p10, after p9, 14d
    11. Testing and Debugging         :p11, after p10, 21d
    12. Documentation                 :p12, after p10, 21d
    13. Final Deployment              :p13, after p12, 10d
```
