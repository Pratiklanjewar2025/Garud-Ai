"""Phase 09 UI Smoke Test: Campaign Correlation, Multi-Entity Graph, and Explainable Risk."""
import os
from pathlib import Path
import secrets
import subprocess
from playwright.sync_api import sync_playwright

from phase01_smoke import fixture

ROOT = Path(__file__).resolve().parents[1]
SCREENSHOTS = ROOT / "docs" / "screenshots"
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def main():
    print("=" * 70, flush=True)
    print("GARUD-AI PHASE 09: UI SMOKE TEST (PLAYWRIGHT)", flush=True)
    print("=" * 70, flush=True)

    email = f"phase09-ui-{secrets.token_hex(6)}@example.com"
    password = secrets.token_urlsafe(24)
    command = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap",
        email, "--stdin-password",
    ]
    done = subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT)
    if done.returncode != 0:
        raise RuntimeError(f"User bootstrap failed: {done.stderr}")
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)

    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        upload_arg = str(apk_path)
    else:
        upload_arg = {
            "name": "phase09-sample.apk",
            "mimeType": "application/vnd.android.package-archive",
            "buffer": fixture(),
        }

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(EDGE), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 950})
        page.goto("http://127.0.0.1:4173", wait_until="networkidle")

        # 1. Sign in
        print("Signing in with investigator credentials...", flush=True)
        page.get_by_label("Email").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()

        # 2. Wait for login and upload APK
        print("Waiting for intake form and uploading APK...", flush=True)
        apk_input = page.get_by_label("Authorized APK")
        apk_input.wait_for(timeout=20000)
        apk_input.set_input_files(upload_arg)
        page.get_by_role("button", name="Upload APK").click()

        # Wait for static analysis to complete and static body to mount
        print("Waiting for static analysis inspection to settle...", flush=True)
        page.wait_for_selector(".static-body", timeout=60000)

        # 3. Locate and click Risk & Campaign Radar tab
        print("Navigating to 'Risk & Campaign Radar' tab...", flush=True)
        radar_tab = page.get_by_role("tab", name="Risk & Campaign Radar")
        radar_tab.wait_for(timeout=30000)
        radar_tab.click()

        # 4. Verify Phase 09 Risk & Campaign Panel elements
        print("Verifying Risk & Campaign Radar panel cards...", flush=True)
        page.get_by_text("Campaign Correlation & Explainable Risk").wait_for(timeout=20000)
        page.get_by_text("Deterministic Risk").wait_for(timeout=10000)
        page.get_by_text("Forensic Completeness").wait_for(timeout=10000)
        page.get_by_text("Confidence Level").wait_for(timeout=10000)
        page.get_by_text("Correlated Campaigns").wait_for(timeout=10000)
        page.get_by_text("Explainable Risk Breakdown by Category").wait_for(timeout=10000)
        page.get_by_text("Data Exfiltration Hypothesis").wait_for(timeout=10000)

        # 5. Test Auditable Override Modal Interaction
        print("Testing Auditable Override modal...", flush=True)
        override_btn = page.get_by_role("button", name="Auditable Override")
        override_btn.click()
        page.get_by_text("Analyst Risk Override").wait_for(timeout=5000)
        justification_input = page.get_by_placeholder("Explain forensic justification, external evidence, or mitigation factors...")
        justification_input.fill("Phase 09 UI automated verification override justification.")
        apply_btn = page.get_by_role("button", name="Apply & Audit Override")
        apply_btn.click()
        page.wait_for_timeout(2000)

        # 6. Capture Desktop Screenshot
        desktop_shot = SCREENSHOTS / "phase09-risk-campaign-radar-desktop.png"
        page.screenshot(path=str(desktop_shot), full_page=True)
        print(f"Captured Risk & Campaign Radar desktop screenshot: {desktop_shot}", flush=True)

        # 7. Mobile responsive verification
        print("Verifying mobile responsiveness...", flush=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(1000)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase09-risk-campaign-radar-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"Captured Risk & Campaign Radar mobile screenshot: {mobile_shot}", flush=True)

        browser.close()

    print("=" * 70, flush=True)
    print("PASS Phase 09 browser UI smoke: Risk & Campaign Radar verified successfully", flush=True)
    print("=" * 70, flush=True)


if __name__ == "__main__":
    main()
