"""End-to-end regression test for real-world APK uploads (with spaces/parentheses/packers) and PDF report generation."""
import json
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

BASE = "http://127.0.0.1:4173"
ROOT = Path(__file__).resolve().parents[2]


def test_real_apk_upload_and_pdf_download():
    email = f"test_fix_{uuid.uuid4().hex[:6]}@example.com"
    password = "TestFixPassword123!"

    cmd = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password"
    ]
    proc = subprocess.run(cmd, input=password + "\n", text=True, capture_output=True, cwd=ROOT)
    assert proc.returncode == 0, f"Account bootstrap failed: {proc.stderr}"

    login_req = urllib.request.Request(
        f"{BASE}/api/v1/auth/login",
        data=json.dumps({"email": email, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(login_req) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        token = body["data"]["access_token"]

    apk_path = ROOT / "APKs for Testing" / "APKs" / "WEDDING INVITATION CARD (2).apk"
    if apk_path.is_file():
        with open(apk_path, "rb") as f:
            apk_bytes = f.read()
    else:
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
            manifest_xml = '<manifest package="org.garud.wedding.invitation" versionCode="1" versionName="1.0"><uses-permission android:name="android.permission.INTERNET"/><application android:label="Wedding Card"><activity android:name=".MainActivity" android:exported="true"/></application></manifest>'
            z.writestr("AndroidManifest.xml", manifest_xml)
            z.writestr("classes.dex", b"\x64\x65\x78\x0a\x30\x33\x35\x00" + b"\x00" * 300)
        apk_bytes = buf.getvalue()

    boundary = "----WebKitFormBoundary" + uuid.uuid4().hex
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nRegression Test Sample\r\n".encode("utf-8"),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"WEDDING INVITATION CARD (2).apk\"\r\nContent-Type: application/vnd.android.package-archive\r\n\r\n".encode("utf-8"),
        apk_bytes,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    body_bytes = b"".join(parts)

    upload_req = urllib.request.Request(
        f"{BASE}/api/v1/apks",
        data=body_bytes,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": str(uuid.uuid4()),
        }
    )

    with urllib.request.urlopen(upload_req) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        inv_id = res["data"]["investigation_id"]

    # Poll until background run settles
    for _ in range(45):
        s_req = urllib.request.Request(f"{BASE}/api/v1/investigations/{inv_id}", headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(s_req) as s_resp:
                s_data = json.loads(s_resp.read().decode("utf-8")).get("data", {})
                if s_data.get("latest_run_id") and s_data.get("status") in ("completed", "partial", "static", "code", "scored", "reported"):
                    break
        except Exception:
            pass
        time.sleep(1)

    report_req = urllib.request.Request(
        f"{BASE}/api/v1/investigations/{inv_id}/reports",
        data=json.dumps({
            "report_type": "executive",
            "format": "pdf",
            "preferred_model": "deterministic_reasoner/1.0"
        }).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": str(uuid.uuid4())
        }
    )
    with urllib.request.urlopen(report_req) as resp:
        rep_data = json.loads(resp.read().decode("utf-8"))["data"]
        report_id = rep_data["id"]

    dl_req = urllib.request.Request(
        f"{BASE}/api/v1/reports/{report_id}/download?format=pdf",
        headers={"Authorization": f"Bearer {token}"}
    )
    with urllib.request.urlopen(dl_req) as resp:
        content_type = resp.headers.get("Content-Type")
        pdf_content = resp.read()
        assert content_type == "application/pdf"
        assert pdf_content.startswith(b"%PDF-")
        assert len(pdf_content) > 500


if __name__ == "__main__":
    test_real_apk_upload_and_pdf_download()
    print("Regression test passed.")

