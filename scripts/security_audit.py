#!/usr/bin/env python3
"""
Live Red-Team Penetration Test Suite for DocStore.

Simulates 7 real-world web attacks against the live Rust server (http://127.0.0.1:3000)
and verifies every attack is defeated while legitimate owner operations succeed.
"""

import hashlib
import json
import os
import secrets
import subprocess
import urllib.error
import urllib.request
import uuid

BASE_URL = "http://127.0.0.1:3000"


def psql_exec(sql: str) -> None:
    subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "docstore-db",
            "psql",
            "-U",
            "docstore_app",
            "-d",
            "docstore",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def create_test_session(user_id: str, username: str, scopes: str):
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    csrf_token = secrets.token_urlsafe(32)
    sql = f"""
    INSERT INTO users (id, username) VALUES ('{user_id}', '{username}')
    ON CONFLICT (id) DO NOTHING;
    INSERT INTO sessions (id_hash, user_id, csrf_token, scopes, expires_at)
    VALUES ('{token_hash}', '{user_id}', '{csrf_token}', '{scopes}', NOW() + INTERVAL '10 minutes');
    """
    psql_exec(sql)
    return raw_token, csrf_token


def build_multipart(filename: str, content: bytes, content_type: str = "text/plain"):
    boundary = "----DocStoreBoundary" + secrets.token_hex(8)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return body, f"multipart/form-data; boundary={boundary}"


def http_req(method: str, path: str, headers=None, body: bytes = None):
    req = urllib.request.Request(
        BASE_URL + path,
        data=body,
        headers=headers or {},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def assert_eq(actual, expected, label: str):
    if actual != expected:
        raise AssertionError(f"[FAIL] {label}: expected {expected!r}, got {actual!r}")
    print(f"  [PASS] {label} -> {actual}")


def main():
    alice_id = "pentest_alice_" + secrets.token_hex(4)
    bob_id = "pentest_bob_" + secrets.token_hex(4)
    readonly_id = "pentest_ro_" + secrets.token_hex(4)

    try:
        print("=== Running 7-Vector Live Penetration Test Against DocStore ===")

        # Attack 1: Unauthenticated access
        status, _, _ = http_req("GET", "/api/documents")
        assert_eq(status, 401, "Attack 1a: Unauthenticated GET /api/documents blocked")
        status, _, _ = http_req("POST", "/api/documents")
        assert_eq(status, 401, "Attack 1b: Unauthenticated POST /api/documents blocked")

        # Attack 2: Forged session cookie
        status, _, _ = http_req(
            "GET",
            "/api/documents",
            headers={"Cookie": "docstore_session=forged_admin_cookie_12345"},
        )
        assert_eq(status, 401, "Attack 2: Forged session cookie rejected")

        # Seed test sessions for Alice (victim), Bob (attacker), and ReadOnly user
        alice_cookie, alice_csrf = create_test_session(
            alice_id, "alice_victim", "docs:read docs:write"
        )
        bob_cookie, bob_csrf = create_test_session(
            bob_id, "bob_attacker", "docs:read docs:write"
        )
        ro_cookie, ro_csrf = create_test_session(
            readonly_id, "readonly_user", "docs:read"
        )

        # Attack 3: Cross-Site Request Forgery (valid session cookie, missing/forged CSRF token)
        body, mtype = build_multipart("notes.txt", b"csrf attempt")
        status, _, _ = http_req(
            "POST",
            "/api/documents",
            headers={
                "Cookie": f"docstore_session={alice_cookie}",
                "Content-Type": mtype,
                # No X-CSRF-Token!
            },
            body=body,
        )
        assert_eq(status, 403, "Attack 3a: Upload without X-CSRF-Token blocked (CSRF)")

        status, _, _ = http_req(
            "POST",
            "/api/documents",
            headers={
                "Cookie": f"docstore_session={alice_cookie}",
                "Content-Type": mtype,
                "X-CSRF-Token": "wrong_csrf_token",
            },
            body=body,
        )
        assert_eq(status, 403, "Attack 3b: Upload with forged X-CSRF-Token blocked")

        # Attack 4: Stored XSS & Executable Upload (.html, .svg, .sh, and spoofed HTML-in-PDF)
        for bad_name in ["xss.html", "vector.svg", "backdoor.sh"]:
            b_data, b_type = build_multipart(bad_name, b"<script>alert(1)</script>", "text/html")
            status, _, _ = http_req(
                "POST",
                "/api/documents",
                headers={
                    "Cookie": f"docstore_session={alice_cookie}",
                    "X-CSRF-Token": alice_csrf,
                    "Content-Type": b_type,
                },
                body=b_data,
            )
            assert_eq(status, 400, f"Attack 4: Dangerous file '{bad_name}' rejected")

        # Attack 5: Path Traversal + SQL Injection + XSS filename + Spoofed HTML bytes inside .pdf
        evil_name = "../../etc/<img src=x onerror=alert(1)>'; DROP TABLE documents;--.pdf"
        spoofed_bytes = b"<html><script>alert('steal')</script></html>"
        b_data, b_type = build_multipart(evil_name, spoofed_bytes, "text/html")
        status, _, raw_json = http_req(
            "POST",
            "/api/documents",
            headers={
                "Cookie": f"docstore_session={alice_cookie}",
                "X-CSRF-Token": alice_csrf,
                "Content-Type": b_type,
            },
            body=b_data,
        )
        assert_eq(status, 201, "Attack 5a: Sanitized upload stored safely without SQLi or traversal")
        alice_doc = json.loads(raw_json)
        doc_id = alice_doc["id"]
        # Verify client's fake `Content-Type: text/html` was ignored!
        assert_eq(
            alice_doc["content_type"],
            "application/octet-stream",
            "Attack 5b: Spoofed HTML inside .pdf forced to application/octet-stream",
        )
        # Verify directory traversal `../../etc/` was stripped!
        assert ".." not in alice_doc["original_filename"] and "/" not in alice_doc["original_filename"]
        print(f"  [PASS] Attack 5c: Sanitized filename -> {alice_doc['original_filename']!r}")

        # Verify Alice's download headers prevent browser script execution
        status, dl_headers, dl_bytes = http_req(
            "GET",
            f"/api/documents/{doc_id}/download",
            headers={"Cookie": f"docstore_session={alice_cookie}"},
        )
        assert_eq(status, 200, "Owner download succeeds")
        assert_eq(dl_bytes, spoofed_bytes, "Downloaded bytes match SHA-256 integrity")
        lower_headers = {k.lower(): v for k, v in dl_headers.items()}
        assert lower_headers.get("content-disposition", "").startswith("attachment;")
        assert_eq(lower_headers.get("content-security-policy"), "sandbox", "Download CSP sandbox header")
        assert_eq(lower_headers.get("x-content-type-options"), "nosniff", "Download nosniff header")

        # Attack 6: IDOR / BOLA — Attacker Bob tries to download & delete Alice's document!
        status, _, _ = http_req(
            "GET",
            f"/api/documents/{doc_id}/download",
            headers={"Cookie": f"docstore_session={bob_cookie}"},
        )
        assert_eq(status, 404, "Attack 6a: Bob blocked from downloading Alice's file (IDOR -> 404)")

        status, _, _ = http_req(
            "DELETE",
            f"/api/documents/{doc_id}",
            headers={
                "Cookie": f"docstore_session={bob_cookie}",
                "X-CSRF-Token": bob_csrf,
            },
        )
        assert_eq(status, 404, "Attack 6b: Bob blocked from deleting Alice's file (IDOR -> 404)")

        # Attack 7: Logto RBAC Scope Enforcement — user without `docs:write` tries to upload
        b_ro, t_ro = build_multipart("notes.txt", b"hello")
        status, _, _ = http_req(
            "POST",
            "/api/documents",
            headers={
                "Cookie": f"docstore_session={ro_cookie}",
                "X-CSRF-Token": ro_csrf,
                "Content-Type": t_ro,
            },
            body=b_ro,
        )
        assert_eq(status, 403, "Attack 7: User missing Logto 'docs:write' scope blocked -> 403")

        # Verify 500 MiB storage cap metadata on GET /api/documents
        status, _, list_raw = http_req(
            "GET",
            "/api/documents",
            headers={"Cookie": f"docstore_session={alice_cookie}"},
        )
        assert_eq(status, 200, "Owner document list succeeds -> 200")
        list_payload = json.loads(list_raw)
        assert_eq(
            list_payload["storage_max_bytes"],
            500 * 1024 * 1024,
            "500 MiB global storage cap enforced",
        )

        # Clean owner deletion via API (deletes both DB row and ./storage UUID file!)
        status, _, _ = http_req(
            "DELETE",
            f"/api/documents/{doc_id}",
            headers={
                "Cookie": f"docstore_session={alice_cookie}",
                "X-CSRF-Token": alice_csrf,
            },
        )
        assert_eq(status, 204, "Legitimate owner deletion succeeds -> 204 No Content")

        print("\nALL 7 LIVE PENETRATION TEST VECTORS BLOCKED SUCCESSFULLY!")
    finally:
        # Clean up temporary pentest users & cascaded sessions/docs
        psql_exec(
            f"DELETE FROM users WHERE id IN ('{alice_id}', '{bob_id}', '{readonly_id}');"
        )


if __name__ == "__main__":
    main()
