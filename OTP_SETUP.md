# FraudGuard Citizen OTP Authentication Setup Guide

FraudGuard verifies Citizen OTP logins using real Email or SMS providers (`includes/OtpService.php`). OTPs are never hardcoded, never stored in plain text (`password_hash`), expire in **5 minutes**, enforce a **45-second** resend cooldown, lock after **5** failed attempts, and refuse to fake delivery when no provider is configured.

---

## 1. Create `.env` Configuration

Copy `.env.example` to `.env` in the project root (`FraudGaurd-main/.env`). FraudGuard loads `.env` automatically on startup without exposing any secret to frontend JS.

---

## 2. Email OTP Setup (Recommended)

### Option A — Standard SMTP (Gmail App Password / Brevo / Mailtrap)
1. If using Gmail, enable **2-Step Verification** on your Google Account and create an **App Password** under *Security -> App Passwords*.
2. Add to `.env`:
   ```env
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USER=your-sender@gmail.com
   SMTP_PASS=your-16-char-app-password
   SMTP_FROM_EMAIL=your-sender@gmail.com
   ```
   *(Port `465` uses implicit SSL; port `587` uses STARTTLS.)*

### Option B — Resend HTTP Email API
1. Create an API key in [Resend](https://resend.com) and verify your sending domain.
2. Add to `.env`:
   ```env
   RESEND_API_KEY=re_xxxxxxxxx
   OTP_FROM_EMAIL=FraudGuard Security <noreply@yourdomain.com>
   ```

---

## 3. SMS OTP Setup (Optional)

### Option A — Twilio
```env
TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxx
TWILIO_AUTH_TOKEN=xxxxxxxxxxxxxxxxxxxx
TWILIO_FROM_NUMBER=+1XXXXXXXXXX
```

### Option B — Fast2SMS (Indian Mobile Numbers)
```env
FAST2SMS_API_KEY=your_fast2sms_api_key
```

---

## 4. Security Notes
- Citizen OTP is strictly restricted to `citizen` accounts. Staff (`admin` and `officer`) authenticate exclusively via the dedicated internal Staff Portal (`admin-login.php`) using passkey/password verification and server-side RBAC.
- Never commit `.env` or share SMTP/API credentials.
