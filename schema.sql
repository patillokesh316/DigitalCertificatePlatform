-- Digital Certificate Verification and Authentication Platform
-- Database Schema (SQLite)

DROP TABLE IF EXISTS verification_logs;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'issuer',   -- 'admin' or 'issuer'
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT UNIQUE NOT NULL,   -- public human-readable ID, e.g. DCP-2026-8F3A9C1B
    student_name TEXT NOT NULL,
    student_email TEXT,
    course_name TEXT NOT NULL,
    institution TEXT NOT NULL DEFAULT 'Shankarlal Khandelwal Arts, Science and Commerce College',
    grade TEXT,
    issue_date TEXT NOT NULL,
    expiry_date TEXT,
    issuer_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'valid',  -- 'valid' or 'revoked'
    integrity_hash TEXT NOT NULL,          -- SHA-256 hash used to detect tampering
    revoke_reason TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    revoked_at TEXT,
    FOREIGN KEY (issuer_id) REFERENCES users (id)
);

CREATE TABLE verification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT NOT NULL,          -- matches certificates.certificate_id (may not exist -> logged anyway)
    result TEXT NOT NULL,                  -- 'valid', 'revoked', 'not_found', 'tampered'
    verified_at TEXT NOT NULL DEFAULT (datetime('now')),
    ip_address TEXT
);

CREATE INDEX idx_cert_certificate_id ON certificates (certificate_id);
CREATE INDEX idx_cert_status ON certificates (status);
CREATE INDEX idx_logs_certificate_id ON verification_logs (certificate_id);
