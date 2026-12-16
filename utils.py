import csv
import hashlib
import io
import os
import secrets
import smtplib
from email.mime.text import MIMEText
from datetime import datetime

from reportlab.lib.pagesizes import landscape, A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor

CERT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "certificates")
os.makedirs(CERT_FOLDER, exist_ok=True)

NAVY = HexColor("#1e2a5e")
INDIGO = HexColor("#3949ab")
GOLD = HexColor("#c9a227")
LIGHT_GREY = HexColor("#f4f5fb")


def generate_certificate_id():
    """Generate a unique, human-readable certificate ID, e.g. DCP-2026-8F3A9C1B."""
    year = datetime.now().year
    token = secrets.token_hex(4).upper()
    return f"DCP-{year}-{token}"


def compute_integrity_hash(certificate_id, student_name, course_name, issue_date, secret_salt="DCP-COLLEGE-PROJECT-SALT"):
    """
    Compute a SHA-256 hash over the certificate's core fields.
    Used at verification time to detect whether the stored record's
    critical fields have been tampered with directly in the database.
    """
    raw = f"{certificate_id}|{student_name}|{course_name}|{issue_date}|{secret_salt}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_certificate_pdf(cert):
    """
    Render a landscape certificate PDF for the given certificate row
    (sqlite3.Row or dict) and save it under static/certificates/.
    Returns the filename (not the full path).
    """
    filename = f"{cert['certificate_id']}.pdf"
    filepath = os.path.join(CERT_FOLDER, filename)

    width, height = landscape(A4)
    c = canvas.Canvas(filepath, pagesize=landscape(A4))

    # Background
    c.setFillColor(colors.white)
    c.rect(0, 0, width, height, fill=1, stroke=0)

    # Outer decorative border
    margin = 14 * mm
    c.setStrokeColor(NAVY)
    c.setLineWidth(3)
    c.rect(margin, margin, width - 2 * margin, height - 2 * margin, fill=0, stroke=1)

    c.setStrokeColor(GOLD)
    c.setLineWidth(1)
    c.rect(margin + 4 * mm, margin + 4 * mm, width - 2 * margin - 8 * mm, height - 2 * margin - 8 * mm, fill=0, stroke=1)

    # Header
    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 26)
    c.drawCentredString(width / 2, height - 42 * mm, "CERTIFICATE OF COMPLETION")

    c.setFillColor(INDIGO)
    c.setFont("Helvetica", 12)
    c.drawCentredString(width / 2, height - 50 * mm, cert["institution"])

    # Decorative line
    c.setStrokeColor(GOLD)
    c.setLineWidth(1.2)
    c.line(width / 2 - 45 * mm, height - 54 * mm, width / 2 + 45 * mm, height - 54 * mm)

    # Body text
    c.setFillColor(colors.HexColor("#333333"))
    c.setFont("Helvetica", 13)
    c.drawCentredString(width / 2, height - 68 * mm, "This is to certify that")

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 26)
    c.drawCentredString(width / 2, height - 80 * mm, cert["student_name"])

    c.setFillColor(colors.HexColor("#333333"))
    c.setFont("Helvetica", 13)
    c.drawCentredString(width / 2, height - 92 * mm, "has successfully completed the course")

    c.setFillColor(INDIGO)
    c.setFont("Helvetica-Bold", 18)
    c.drawCentredString(width / 2, height - 102 * mm, cert["course_name"])

    if cert["grade"]:
        c.setFillColor(colors.HexColor("#333333"))
        c.setFont("Helvetica", 12)
        c.drawCentredString(width / 2, height - 112 * mm, f"Grade / Score: {cert['grade']}")

    # Footer: dates, cert id, signature
    footer_y = margin + 18 * mm
    c.setFont("Helvetica", 10)
    c.setFillColor(colors.HexColor("#555555"))
    c.drawString(margin + 20 * mm, footer_y, f"Issue Date: {cert['issue_date']}")
    c.drawString(margin + 20 * mm, footer_y - 6 * mm, f"Certificate ID: {cert['certificate_id']}")

    c.drawRightString(width - margin - 20 * mm, footer_y, "Authorized Signatory")
    c.setStrokeColor(colors.HexColor("#555555"))
    c.line(width - margin - 60 * mm, footer_y + 4 * mm, width - margin - 20 * mm, footer_y + 4 * mm)

    c.setFont("Helvetica-Oblique", 8)
    c.setFillColor(colors.HexColor("#888888"))
    c.drawCentredString(width / 2, margin + 6 * mm,
                         "Verify authenticity at /verify using the Certificate ID or QR code above")

    c.showPage()
    c.save()
    return filename


# ---------------------------------------------------------------------------
# OTP (One-Time Password) for two-factor login
# ---------------------------------------------------------------------------
OTP_TTL_SECONDS = 300  # 5 minutes


def generate_otp():
    """Generate a random 6-digit numeric OTP as a string, e.g. '048213'."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp, salt):
    """Hash an OTP together with a per-attempt salt so the raw code is
    never stored in the session/session cookie."""
    return hashlib.sha256(f"{otp}:{salt}".encode("utf-8")).hexdigest()


def send_otp_email(to_email, otp, full_name=""):
    """
    Attempt to send the OTP by email using SMTP settings from environment
    variables (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM).

    If SMTP is not configured (the common case for a local college-project
    demo), this falls back to "demo mode": the OTP is printed to the
    server console and the caller displays it directly on the web page,
    clearly labelled as a demo, so the login flow can still be graded /
    demonstrated without a real mail server.

    Returns True if a real email was sent, False if demo mode was used.
    """
    smtp_host = os.environ.get("SMTP_HOST")
    smtp_user = os.environ.get("SMTP_USER")
    smtp_password = os.environ.get("SMTP_PASSWORD")
    smtp_from = os.environ.get("SMTP_FROM", smtp_user or "no-reply@dcp-platform.local")
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))

    if smtp_host and smtp_user and smtp_password:
        try:
            msg = MIMEText(
                f"Hello {full_name or ''},\n\n"
                f"Your Digital Certificate Platform login verification code is: {otp}\n"
                f"This code expires in {OTP_TTL_SECONDS // 60} minutes.\n\n"
                f"If you did not attempt to log in, you can safely ignore this email."
            )
            msg["Subject"] = "Your DCP Platform Login Code"
            msg["From"] = smtp_from
            msg["To"] = to_email

            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls()
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_from, [to_email], msg.as_string())
            return True
        except Exception as exc:  # pragma: no cover - network dependent
            print(f"[OTP] Email send failed ({exc}); falling back to demo mode.")

    # Demo mode: no SMTP configured (or send failed) -> log to console
    print(f"[OTP][DEMO MODE] Login code for {to_email}: {otp}  (valid {OTP_TTL_SECONDS // 60} min)")
    return False


# ---------------------------------------------------------------------------
# CSV certificate import ÔÇö parsing & field-level validation
# ---------------------------------------------------------------------------
CSV_REQUIRED_COLUMNS = ["certificate_id", "student_name", "course", "college", "issue_date", "status"]
CSV_VALID_STATUSES = {"valid", "revoked"}

CSV_TEMPLATE_CONTENT = (
    "certificate_id,student_name,course,college,issue_date,status\r\n"
    "CERT001,Lokesh Patil,BCA,ABC College,2026-09-01,Valid\r\n"
    "CERT002,Rahul Sharma,BCA,XYZ College,2026-09-02,Valid\r\n"
    "CERT003,Amit Patil,BCA,ABC College,2026-09-03,Revoked\r\n"
)


def parse_and_validate_csv(content):
    """
    Parse a certificate-import CSV file (already-decoded string content) and
    validate every row's fields. Does NOT touch the database and does NOT
    check for duplicate certificate IDs against existing records ÔÇö that is
    the caller's responsibility (it needs a live DB connection).

    Expected columns (case-insensitive, any order):
        certificate_id, student_name, course, college, issue_date, status

    Returns a dict:
        {
            "total": int,                # number of data rows encountered
            "valid_rows": [ {certificate_id, student_name, course,
                              college, issue_date, status}, ... ],
            "invalid_rows": [ {"row": int, "data": {...raw...},
                                "errors": [str, ...]}, ... ],
            "file_error": str or None,   # set if the whole file is unusable
        }
    Never raises ÔÇö any parsing problem is captured in "file_error" so the
    caller can show a friendly message instead of crashing.
    """
    result = {"total": 0, "valid_rows": [], "invalid_rows": [], "file_error": None}

    if content is None:
        result["file_error"] = "No file content received."
        return result

    content = content.strip()
    if not content:
        result["file_error"] = "The CSV file is empty."
        return result

    try:
        reader = csv.DictReader(io.StringIO(content))
        fieldnames = reader.fieldnames
    except csv.Error as exc:
        result["file_error"] = f"Could not parse this as a CSV file ({exc})."
        return result

    if not fieldnames:
        result["file_error"] = "The CSV file has no header row."
        return result

    # Map lower-cased/trimmed header name -> actual header name used in the file
    normalized_fields = {}
    for f in fieldnames:
        if f is not None:
            normalized_fields[f.strip().lower()] = f

    missing = [c for c in CSV_REQUIRED_COLUMNS if c not in normalized_fields]
    if missing:
        result["file_error"] = (
            "Missing required column(s): " + ", ".join(missing) +
            ". Expected columns: " + ", ".join(CSV_REQUIRED_COLUMNS)
        )
        return result

    def get_field(raw_row, col):
        key = normalized_fields.get(col)
        val = raw_row.get(key, "") if key else ""
        return (val or "").strip()

    row_num = 1  # header counts as row 1, so first data row is row 2
    try:
        for raw_row in reader:
            row_num += 1
            result["total"] += 1
            errors = []

            certificate_id = get_field(raw_row, "certificate_id")
            student_name = get_field(raw_row, "student_name")
            course = get_field(raw_row, "course")
            college = get_field(raw_row, "college")
            issue_date = get_field(raw_row, "issue_date")
            status_raw = get_field(raw_row, "status")
            status = status_raw.lower()

            if not certificate_id:
                errors.append("Certificate ID is required.")
            if not student_name:
                errors.append("Student name is required.")
            if not course:
                errors.append("Course is required.")
            if not college:
                errors.append("College is required.")
            if not issue_date:
                errors.append("Issue date is required.")
            else:
                try:
                    datetime.strptime(issue_date, "%Y-%m-%d")
                except ValueError:
                    errors.append("Issue date must be in YYYY-MM-DD format.")
            if not status_raw:
                errors.append("Status is required.")
            elif status not in CSV_VALID_STATUSES:
                errors.append(f"Status must be 'Valid' or 'Revoked' (got '{status_raw}').")

            if errors:
                result["invalid_rows"].append({"row": row_num, "data": dict(raw_row), "errors": errors})
            else:
                result["valid_rows"].append({
                    "certificate_id": certificate_id,
                    "student_name": student_name,
                    "course": course,
                    "college": college,
                    "issue_date": issue_date,
                    "status": status,
                })
    except csv.Error as exc:
        result["file_error"] = f"Malformed CSV data while reading rows: {exc}"

    return result