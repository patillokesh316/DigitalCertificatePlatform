# Digital Certificate Verification and Authentication Platform

A full-stack final-year BCA project: a Flask web application that lets an
institution **issue**, **manage**, and **publicly verify** digital
certificates, with tamper-evidence, QR codes, and downloadable PDF
certificates.

---

## 1. Features

- **Issuer authentication** — register / log in (first registered user
  automatically becomes `admin`, everyone after is an `issuer`).
- **Two-factor login (OTP)** — after a correct password, a 6-digit
  one-time code is required to complete login. If no SMTP server is
  configured, the app runs in **Demo Mode**: the code is shown directly
  on the verification page (clearly labelled) and printed to the server
  console, so the flow is fully demonstrable without real email setup.
  Configure `SMTP_HOST` / `SMTP_USER` / `SMTP_PASSWORD` (and optionally
  `SMTP_PORT`, `SMTP_FROM`) as environment variables to send real emails.
- **Live camera QR scanner** (`/scan`) — open on a phone or laptop,
  grant camera access, and it decodes a certificate's QR code and jumps
  straight to that certificate's verification result. Falls back
  gracefully to manual ID entry if no camera is available.
- **Security hardening**:
  - CSRF tokens on every state-changing form.
  - Login lockout after 5 failed attempts (2-minute cooldown per username).
  - Security response headers (`X-Content-Type-Options`, `X-Frame-Options`,
    `Referrer-Policy`).
  - OTP codes are never stored in plain text — only a salted SHA-256 hash
    lives in the session, with a 5-minute expiry and a 5-attempt limit.
- **Dashboard trend chart** — a 14-day certificate issuance chart
  (Chart.js) alongside the existing stat cards.
- **Dark mode toggle** — remembered across visits via `localStorage`.
- **Print-friendly certificate summary** — a "Print Summary" button on
  each certificate's detail page.
- **Bulk CSV certificate import (admin-only)** — upload a CSV of many
  certificates at once, with an attractive drag-and-drop UI, live
  validation, duplicate detection against the existing database, and a
  clear import summary (total / imported / duplicates / invalid / failed
  rows). A sample template is downloadable from the same page.
- **Issue certificates** — a form that creates a unique Certificate ID
  (e.g. `DCP-2026-8F3A9C1B`), stores it in the database, and auto-generates
  a professionally laid-out **PDF certificate**.
- **Tamper-evident integrity check** — every certificate stores a SHA-256
  hash computed from its core fields. If anyone edits the database record
  directly, verification will detect the mismatch and flag it as
  "tampered" instead of silently showing wrong data.
- **Public verification page** — anyone (no login required) can enter a
  Certificate ID, or scan the certificate's **QR code**, and instantly see
  whether it is `valid`, `revoked`, `tampered`, or `not found`.
- **Revoke / reinstate** certificates, with a reason logged.
- **Dashboard** — total / valid / revoked certificate counts and total
  verification count, plus recent activity.
- **Certificate list** — search by name / ID / course, filter by status.
- **Verification log / audit trail** — every verification attempt
  (successful or not) is recorded with a timestamp and IP address.
- **Attractive, responsive UI** — blue/indigo academic theme, sidebar
  dashboard for issuers, a public landing page + navbar for visitors.

---

## 2. Tech Stack

| Layer      | Technology                                             |
|------------|---------------------------------------------------------|
| Backend    | Python 3, Flask                                          |
| Database   | SQLite (via Python's built-in `sqlite3` — no ORM needed) |
| Frontend   | Jinja2 templates, plain HTML/CSS/JavaScript               |
| PDF        | ReportLab                                                 |
| QR Code    | qrcode.js (loaded from CDN, rendered client-side)         |
| Auth       | Flask sessions + Werkzeug password hashing                |

No heavy frameworks (React, Bootstrap-JS, SQLAlchemy, Flask-Login) are
used — this keeps the project easy to explain line-by-line in a viva and
easy to run with almost no dependencies.

---

## 3. Project Structure

```
DigitalCertificatePlatform/
├── app.py                  # All Flask routes (auth, dashboard, certificates, public verify)
├── database.py             # SQLite connection + query helpers
├── utils.py                # Certificate ID generation, SHA-256 hashing, PDF rendering
├── schema.sql               # Database schema (users, certificates, verification_logs)
├── requirements.txt
├── instance/
│   └── certificates.db      # Created automatically on first run
├── static/
│   ├── css/style.css
│   ├── js/script.js
│   └── certificates/        # Generated certificate PDFs land here
└── templates/
    ├── base.html            # Shared layout (public navbar / issuer sidebar)
    ├── index.html            # Public landing page
    ├── login.html / register.html
    ├── dashboard.html
    ├── certificates.html     # List + search + filter
    ├── issue_certificate.html
    ├── certificate_detail.html
    ├── verify.html            # Public search form
    ├── verify_result.html     # Public verification result
    ├── verifications.html     # Issuer-only audit log
    └── 404.html
```

---

## 4. Setup & Run

```bash
# 1. (Recommended) create a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

The SQLite database (`instance/certificates.db`) and its tables are
created automatically the first time you run the app — no manual setup
needed. The **first account you register becomes the admin**.

---

## 5. How Verification Works

1. When a certificate is issued, the server computes
   `SHA256(certificate_id | student_name | course_name | issue_date | salt)`
   and stores it as `integrity_hash`.
2. When someone verifies a certificate (via the public form or by
   scanning its QR code), the server re-fetches the record, recomputes
   the same hash from the *current* stored fields, and compares it:
   - Hash mismatch → **Tampered**
   - Hash matches but `status = revoked` → **Revoked**
   - Hash matches and `status = valid` → **Valid**
   - No matching Certificate ID → **Not Found**
3. Every verification attempt (whatever the outcome) is logged in
   `verification_logs` with a timestamp and IP address, visible to
   issuers on the **Verification Log** page and on each certificate's
   detail page.

---

## 6. Demo Walkthrough (for viva)

1. Register the first account → you're the `admin`.
2. Log in with the password → you'll land on **Two-Step Verification**.
   Since no SMTP server is configured out of the box, the 6-digit code is
   shown right on the page under "Demo Mode" — enter it to complete login.
3. Go to **Issue Certificate**, fill in a student's details → a unique
   Certificate ID is generated and a PDF is ready to download.
4. Open the certificate's **detail page** → shows its QR code (linking to
   the public verify page for that certificate), a Download PDF button,
   and a Print Summary button.
5. Open **Scan QR Code** (from the navbar/sidebar) on your phone, point it
   at the certificate's QR code (e.g. on the downloaded PDF or the screen)
   → it jumps straight to the verification result.
6. Or open the **public verify page** (logged out, in a new tab) and paste
   the Certificate ID → shows "Valid".
7. Go back, click **Revoke Certificate**, give a reason → verify again on
   the public page → now shows "Revoked" with the reason.
8. To demonstrate tamper detection: open the SQLite DB directly (e.g. with
   `sqlite3 instance/certificates.db`) and run
   `UPDATE certificates SET student_name='Someone Else' WHERE id=1;`,
   then verify that certificate again → shows "Integrity Check Failed".
9. Show the **Dashboard** (live counts + 14-day issuance chart) and
   **Verification Log** (full audit trail of every check performed,
   including failed ones). Try the dark mode toggle in the top bar.
10. To demonstrate login lockout: try logging in with a wrong password
    5 times in a row for the same username → the account is temporarily
    locked for 2 minutes.
11. As the **admin**, open **Import CSV** from the sidebar, download the
    sample template, then drag-and-drop it back in → watch the progress
    bar and the import summary (Total / Imported / Duplicates / Invalid).
    Re-upload the same file to see every row reported as a duplicate.
    Edit the file to introduce a bad date or an invalid status value and
    re-upload to see per-row error messages. Log in as a non-admin
    `issuer` account and confirm the Import CSV option is not available
    and the page/endpoint redirects away.

---

## 7. Notes

- This is a self-contained educational project. The password hashing,
  session handling, and hash-based integrity checks are real and
  functional, but for a production deployment you would additionally
  want HTTPS, environment-based secrets, rate limiting on the verify
  endpoint, and a more robust database (PostgreSQL/MySQL).
- Change `app.secret_key` in `app.py` (or set the `DCP_SECRET_KEY`
  environment variable) before any real deployment.
