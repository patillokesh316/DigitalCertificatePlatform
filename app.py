"""
Digital Certificate Verification and Authentication Platform
Final-year BCA project — Flask backend.

Run with:  python app.py
Then open: http://127.0.0.1:5000
"""

import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, send_from_directory, jsonify, abort, Response
)
from werkzeug.security import generate_password_hash, check_password_hash

import database as db
from utils import (
    generate_certificate_id, compute_integrity_hash, generate_certificate_pdf, CERT_FOLDER,
    generate_otp, hash_otp, send_otp_email, OTP_TTL_SECONDS,
    parse_and_validate_csv, CSV_TEMPLATE_CONTENT
)

app = Flask(__name__)
app.secret_key = os.environ.get("DCP_SECRET_KEY", "dev-secret-key-change-in-production")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# ---------------------------------------------------------------------------
# Startup: make sure the database exists
# ---------------------------------------------------------------------------
db.init_db()

# ---------------------------------------------------------------------------
# Security: brute-force login lockout (in-memory, per-process — resets on
# restart; fine for a demo/college project, would be Redis/DB in production)
# ---------------------------------------------------------------------------
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 120
_login_attempts = {}  # username -> {"count": int, "locked_until": float}


def is_locked_out(username):
    entry = _login_attempts.get(username)
    if not entry:
        return False, 0
    remaining = entry.get("locked_until", 0) - time.time()
    if remaining > 0:
        return True, int(remaining)
    return False, 0


def register_failed_attempt(username):
    entry = _login_attempts.setdefault(username, {"count": 0, "locked_until": 0})
    entry["count"] += 1
    if entry["count"] >= MAX_LOGIN_ATTEMPTS:
        entry["locked_until"] = time.time() + LOCKOUT_SECONDS
        entry["count"] = 0


def clear_login_attempts(username):
    _login_attempts.pop(username, None)


# ---------------------------------------------------------------------------
# Security: CSRF protection (lightweight, no external dependency)
# ---------------------------------------------------------------------------
@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        submitted = request.form.get("csrf_token")
        if not token or not submitted or not secrets.compare_digest(token, submitted):
            abort(400, description="Invalid or missing CSRF token. Please refresh the page and try again.")


def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(24)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


# ---------------------------------------------------------------------------
# Security: basic HTTP security headers on every response
# ---------------------------------------------------------------------------
@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """Like login_required, but additionally requires role == 'admin'.
    Used for the CSV import feature — normal issuer accounts must not be
    able to bulk-import certificate data."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        user = current_user()
        if not user or user["role"] != "admin":
            flash("This feature is restricted to admin accounts.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    if "user_id" not in session:
        return None
    return db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))


@app.context_processor
def inject_user():
    return {"current_user": current_user()}


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    stats = get_public_stats()
    return render_template("index.html", stats=stats, force_public=True)


def get_public_stats():
    total = db.query_one("SELECT COUNT(*) c FROM certificates")["c"]
    valid = db.query_one("SELECT COUNT(*) c FROM certificates WHERE status='valid'")["c"]
    revoked = db.query_one("SELECT COUNT(*) c FROM certificates WHERE status='revoked'")["c"]
    verifications = db.query_one("SELECT COUNT(*) c FROM verification_logs")["c"]
    return {"total": total, "valid": valid, "revoked": revoked, "verifications": verifications}


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if request.method == "POST":
        cert_id = request.form.get("certificate_id", "").strip()
        if not cert_id:
            flash("Please enter a Certificate ID.", "warning")
            return redirect(url_for("verify"))
        return redirect(url_for("verify_result", certificate_id=cert_id))
    return render_template("verify.html", force_public=True)


@app.route("/verify/<certificate_id>")
def verify_result(certificate_id):
    cert = db.query_one("SELECT c.*, u.full_name AS issuer_name FROM certificates c "
                         "JOIN users u ON u.id = c.issuer_id WHERE c.certificate_id = ?",
                         (certificate_id,))

    ip = request.remote_addr

    if cert is None:
        db.execute("INSERT INTO verification_logs (certificate_id, result, ip_address) VALUES (?, ?, ?)",
                   (certificate_id, "not_found", ip))
        return render_template("verify_result.html", cert=None, result="not_found", certificate_id=certificate_id, force_public=True)

    # Tamper check: recompute hash from stored fields and compare
    expected_hash = compute_integrity_hash(cert["certificate_id"], cert["student_name"],
                                            cert["course_name"], cert["issue_date"])
    if expected_hash != cert["integrity_hash"]:
        result = "tampered"
    elif cert["status"] == "revoked":
        result = "revoked"
    else:
        result = "valid"

    db.execute("INSERT INTO verification_logs (certificate_id, result, ip_address) VALUES (?, ?, ?)",
               (certificate_id, result, ip))

    return render_template("verify_result.html", cert=cert, result=result, certificate_id=certificate_id, force_public=True)


@app.route("/scan")
def scan_qr():
    """Mobile/desktop camera-based QR scanner that jumps straight to a
    certificate's verification result once a code is decoded."""
    return render_template("scan.html", force_public=True)


@app.route("/certificates/<certificate_id>/pdf")
def download_pdf(certificate_id):
    """Public download of the certificate PDF (regenerated on the fly if missing)."""
    cert = db.query_one("SELECT * FROM certificates WHERE certificate_id = ?", (certificate_id,))
    if cert is None:
        flash("Certificate not found.", "danger")
        return redirect(url_for("verify"))

    filename = f"{certificate_id}.pdf"
    filepath = os.path.join(CERT_FOLDER, filename)
    if not os.path.exists(filepath):
        generate_certificate_pdf(cert)

    return send_from_directory(CERT_FOLDER, filename, as_attachment=True)


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not all([full_name, username, email, password]):
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))
        if len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
            return redirect(url_for("register"))

        try:
            # First-ever registered user becomes admin automatically
            existing_users = db.query_one("SELECT COUNT(*) c FROM users")["c"]
            role = "admin" if existing_users == 0 else "issuer"

            db.execute(
                "INSERT INTO users (full_name, username, email, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                (full_name, username, email, generate_password_hash(password), role)
            )
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "danger")
            return redirect(url_for("register"))

        flash("Account created successfully. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", force_public=True)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        locked, remaining = is_locked_out(username)
        if locked:
            flash(f"Too many failed attempts. Try again in {remaining} seconds.", "danger")
            return redirect(url_for("login"))

        user = db.query_one("SELECT * FROM users WHERE username = ?", (username,))
        if user is None or not check_password_hash(user["password_hash"], password):
            register_failed_attempt(username)
            flash("Invalid username or password.", "danger")
            return redirect(url_for("login"))

        clear_login_attempts(username)

        # Password correct -> start step 2 (OTP) rather than logging in directly
        start_otp_challenge(user)
        next_url = request.args.get("next", "")
        if next_url:
            session["otp_next_url"] = next_url
        return redirect(url_for("verify_otp"))

    return render_template("login.html", force_public=True)


def start_otp_challenge(user):
    otp = generate_otp()
    salt = secrets.token_hex(8)
    session["otp_user_id"] = user["id"]
    session["otp_hash"] = hash_otp(otp, salt)
    session["otp_salt"] = salt
    session["otp_expires"] = time.time() + OTP_TTL_SECONDS
    session["otp_attempts"] = 0
    sent_by_email = send_otp_email(user["email"], otp, user["full_name"])
    session["otp_demo_code"] = None if sent_by_email else otp  # only shown when no real email was sent


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if "otp_user_id" not in session:
        flash("Please log in again.", "warning")
        return redirect(url_for("login"))

    user = db.query_one("SELECT * FROM users WHERE id = ?", (session["otp_user_id"],))
    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        if time.time() > session.get("otp_expires", 0):
            flash("Your verification code has expired. Please request a new one.", "warning")
            return redirect(url_for("verify_otp"))

        if session.get("otp_attempts", 0) >= 5:
            flash("Too many incorrect attempts. Please log in again.", "danger")
            session.clear()
            return redirect(url_for("login"))

        code = request.form.get("otp", "").strip()
        expected = session.get("otp_hash")
        salt = session.get("otp_salt")

        if expected and salt and secrets.compare_digest(hash_otp(code, salt), expected):
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            next_url = session.pop("otp_next_url", None) or url_for("dashboard")
            for k in ("otp_user_id", "otp_hash", "otp_salt", "otp_expires", "otp_attempts", "otp_demo_code"):
                session.pop(k, None)
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(next_url)

        session["otp_attempts"] = session.get("otp_attempts", 0) + 1
        flash("Incorrect verification code. Please try again.", "danger")
        return redirect(url_for("verify_otp"))

    seconds_left = max(0, int(session.get("otp_expires", 0) - time.time()))
    return render_template(
        "verify_otp.html", force_public=True,
        email=user["email"], seconds_left=seconds_left,
        demo_code=session.get("otp_demo_code")
    )


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    if "otp_user_id" not in session:
        return redirect(url_for("login"))
    user = db.query_one("SELECT * FROM users WHERE id = ?", (session["otp_user_id"],))
    if user:
        start_otp_challenge(user)
        flash("A new verification code has been sent.", "info")
    return redirect(url_for("verify_otp"))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Protected (admin/issuer) routes
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    stats = get_public_stats()
    recent = db.query_all(
        "SELECT * FROM certificates ORDER BY created_at DESC LIMIT 6"
    )
    recent_logs = db.query_all(
        "SELECT * FROM verification_logs ORDER BY verified_at DESC LIMIT 6"
    )
    trend_rows = db.query_all(
        "SELECT date(created_at) d, COUNT(*) c FROM certificates "
        "WHERE created_at >= date('now', '-13 days') GROUP BY d ORDER BY d"
    )
    trend_map = {row["d"]: row["c"] for row in trend_rows}
    trend_labels, trend_values = [], []
    for i in range(13, -1, -1):
        day = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
        trend_labels.append(day[5:])  # MM-DD
        trend_values.append(trend_map.get(day, 0))

    return render_template("dashboard.html", stats=stats, recent=recent, recent_logs=recent_logs,
                            trend_labels=trend_labels, trend_values=trend_values)


@app.route("/certificates")
@login_required
def certificates_list():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()

    sql = "SELECT * FROM certificates WHERE 1=1"
    params = []
    if q:
        sql += " AND (student_name LIKE ? OR certificate_id LIKE ? OR course_name LIKE ?)"
        like = f"%{q}%"
        params += [like, like, like]
    if status in ("valid", "revoked"):
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY created_at DESC"

    certs = db.query_all(sql, tuple(params))
    return render_template("certificates.html", certs=certs, q=q, status=status)


@app.route("/certificates/issue", methods=["GET", "POST"])
@login_required
def issue_certificate():
    if request.method == "POST":
        student_name = request.form.get("student_name", "").strip()
        student_email = request.form.get("student_email", "").strip()
        course_name = request.form.get("course_name", "").strip()
        institution = request.form.get("institution", "").strip() or \
            "Shankarlal Khandelwal Arts, Science and Commerce College"
        grade = request.form.get("grade", "").strip()
        issue_date = request.form.get("issue_date") or datetime.now().strftime("%Y-%m-%d")
        expiry_date = request.form.get("expiry_date") or None

        if not student_name or not course_name:
            flash("Student name and course name are required.", "danger")
            return redirect(url_for("issue_certificate"))

        certificate_id = generate_certificate_id()
        integrity_hash = compute_integrity_hash(certificate_id, student_name, course_name, issue_date)

        db.execute(
            """INSERT INTO certificates
               (certificate_id, student_name, student_email, course_name, institution,
                grade, issue_date, expiry_date, issuer_id, status, integrity_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', ?)""",
            (certificate_id, student_name, student_email, course_name, institution,
             grade, issue_date, expiry_date, session["user_id"], integrity_hash)
        )

        cert = db.query_one("SELECT * FROM certificates WHERE certificate_id = ?", (certificate_id,))
        generate_certificate_pdf(cert)

        flash(f"Certificate {certificate_id} issued successfully.", "success")
        return redirect(url_for("certificate_detail", certificate_id=certificate_id))

    return render_template("issue_certificate.html", today=datetime.now().strftime("%Y-%m-%d"))


@app.route("/certificates/<certificate_id>")
@login_required
def certificate_detail(certificate_id):
    cert = db.query_one(
        "SELECT c.*, u.full_name AS issuer_name FROM certificates c "
        "JOIN users u ON u.id = c.issuer_id WHERE c.certificate_id = ?",
        (certificate_id,)
    )
    if cert is None:
        flash("Certificate not found.", "danger")
        return redirect(url_for("certificates_list"))

    logs = db.query_all(
        "SELECT * FROM verification_logs WHERE certificate_id = ? ORDER BY verified_at DESC",
        (certificate_id,)
    )
    verify_url = url_for("verify_result", certificate_id=certificate_id, _external=True)
    return render_template("certificate_detail.html", cert=cert, logs=logs, verify_url=verify_url)


@app.route("/certificates/<certificate_id>/revoke", methods=["POST"])
@login_required
def revoke_certificate(certificate_id):
    reason = request.form.get("reason", "").strip()
    _, rowcount = db.execute(
        "UPDATE certificates SET status='revoked', revoke_reason=?, revoked_at=datetime('now') "
        "WHERE certificate_id = ? AND status = 'valid'",
        (reason, certificate_id)
    )
    if rowcount:
        flash(f"Certificate {certificate_id} has been revoked.", "success")
    else:
        flash("Certificate could not be revoked (not found or already revoked).", "warning")
    return redirect(url_for("certificate_detail", certificate_id=certificate_id))


@app.route("/certificates/<certificate_id>/reinstate", methods=["POST"])
@login_required
def reinstate_certificate(certificate_id):
    _, rowcount = db.execute(
        "UPDATE certificates SET status='valid', revoke_reason=NULL, revoked_at=NULL "
        "WHERE certificate_id = ? AND status = 'revoked'",
        (certificate_id,)
    )
    if rowcount:
        flash(f"Certificate {certificate_id} has been reinstated.", "success")
    return redirect(url_for("certificate_detail", certificate_id=certificate_id))


@app.route("/verifications")
@login_required
def verifications_history():
    logs = db.query_all("SELECT * FROM verification_logs ORDER BY verified_at DESC LIMIT 200")
    return render_template("verifications.html", logs=logs)


# ---------------------------------------------------------------------------
# CSV certificate import (admin-only)
# ---------------------------------------------------------------------------
@app.route("/certificates/import", methods=["GET"])
@admin_required
def import_csv_page():
    return render_template("import_csv.html")


@app.route("/certificates/import/template")
@admin_required
def import_csv_template():
    return Response(
        CSV_TEMPLATE_CONTENT,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=certificate_import_template.csv"}
    )


@app.route("/certificates/import/upload", methods=["POST"])
@admin_required
def import_csv_upload():
    def respond(status_code, **payload):
        wants_json = (
            request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in (request.headers.get("Accept") or "")
        )
        if wants_json:
            return jsonify(payload), status_code
        # Non-JS fallback: flash a summary and re-render the upload page
        if payload.get("error"):
            flash(payload["error"], "danger")
        else:
            flash(
                f"CSV import complete — Total: {payload['total_rows']}, "
                f"Imported: {payload['imported']}, Duplicates: {payload['duplicates']}, "
                f"Invalid: {payload['invalid']}, Failed: {payload['failed']}.",
                "success" if payload.get("imported") else "warning"
            )
        return render_template("import_csv.html", summary=payload if not payload.get("error") else None), \
            (200 if status_code < 400 else status_code)

    upload = request.files.get("csv_file")
    if upload is None or upload.filename == "":
        return respond(400, error="No file was selected. Please choose a CSV file to upload.")

    filename = upload.filename
    if not filename.lower().endswith(".csv"):
        return respond(400, error=f'"{filename}" is not a CSV file. Please upload a file with a .csv extension.')

    try:
        raw_bytes = upload.read()
        content = raw_bytes.decode("utf-8-sig", errors="replace")
    except Exception as exc:
        return respond(400, error=f"Could not read the uploaded file: {exc}")

    result = parse_and_validate_csv(content)
    if result["file_error"]:
        return respond(400, error=result["file_error"])

    imported = 0
    duplicates = 0
    failed = 0
    seen_in_batch = set()

    for row in result["valid_rows"]:
        cert_id = row["certificate_id"]

        if cert_id in seen_in_batch:
            duplicates += 1
            continue
        existing = db.query_one("SELECT id FROM certificates WHERE certificate_id = ?", (cert_id,))
        if existing is not None:
            duplicates += 1
            continue

        integrity_hash = compute_integrity_hash(cert_id, row["student_name"], row["course"], row["issue_date"])
        try:
            db.execute(
                """INSERT INTO certificates
                   (certificate_id, student_name, student_email, course_name, institution,
                    grade, issue_date, expiry_date, issuer_id, status, integrity_hash,
                    revoke_reason, revoked_at)
                   VALUES (?, ?, NULL, ?, ?, NULL, ?, NULL, ?, ?, ?, ?, ?)""",
                (cert_id, row["student_name"], row["course"], row["college"], row["issue_date"],
                 session["user_id"], row["status"], integrity_hash,
                 "Imported as revoked via CSV" if row["status"] == "revoked" else None,
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S") if row["status"] == "revoked" else None)
            )
            seen_in_batch.add(cert_id)
            imported += 1
        except sqlite3.IntegrityError:
            duplicates += 1
        except Exception:
            failed += 1

    invalid_preview = result["invalid_rows"][:50]  # cap what we send back, to stay light
    summary = {
        "total_rows": result["total"],
        "imported": imported,
        "duplicates": duplicates,
        "invalid": len(result["invalid_rows"]),
        "failed": failed,
        "invalid_details": invalid_preview,
        "truncated_invalid_details": len(result["invalid_rows"]) > len(invalid_preview),
    }
    return respond(200, **summary)


# ---------------------------------------------------------------------------
# JSON API (for the client-side dashboard chart / potential integrations)
# ---------------------------------------------------------------------------
@app.route("/api/stats")
def api_stats():
    return jsonify(get_public_stats())


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    return render_template("404.html", force_public=True), 404


@app.errorhandler(400)
def bad_request(e):
    flash(str(e.description) if hasattr(e, "description") else "Bad request.", "danger")
    return redirect(request.referrer or url_for("index"))


if __name__ == "__main__":
    app.run(debug=True)
