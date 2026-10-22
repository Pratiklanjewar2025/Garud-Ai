"""Phase 10 UI Smoke Test: Forensic Chain of Custody, Differential Runs & Coverage Matrix."""
from pathlib import Path
import re
import secrets
import subprocess
from playwright.sync_api import sync_playwright

from phase01_smoke import fixture

ROOT = Path(__file__).resolve().parents[1]
SCREENSHOTS = ROOT / "docs" / "screenshots"
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def main():
    print("=" * 70, flush=True)
    print("GARUD-AI PHASE 10: UI SMOKE TEST (PLAYWRIGHT)", flush=True)
    print("=" * 70, flush=True)

    email = f"phase10-ui-{secrets.token_hex(6)}@example.com"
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
            "name": "phase10-sample.apk",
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

        # 2. Upload APK
        print("Waiting for intake form and uploading APK...", flush=True)
        apk_input = page.get_by_label("Authorized APK")
        apk_input.wait_for(timeout=20000)
        apk_input.set_input_files(upload_arg)
        page.get_by_role("button", name="Upload APK").click()

        # Wait for static analysis to complete and static body to mount
        print("Waiting for static analysis inspection to settle...", flush=True)
        page.wait_for_selector(".static-body", timeout=60000)

        # 3. Locate and click Forensic Chain & Coverage tab
        print("Navigating to 'Forensic Chain & Coverage' tab...", flush=True)
        chain_tab = page.get_by_role("tab", name="Forensic Chain & Coverage")
        chain_tab.wait_for(timeout=30000)
        chain_tab.click()

        # 4. Verify Phase 10 Custody Panel elements
        print("Verifying Forensic Chain panel elements...", flush=True)
        page.get_by_text("Forensic Chain, Differential Runs & Blind Spots").wait_for(timeout=20000)
        page.get_by_text("Chain Status").wait_for(timeout=10000)
        page.get_by_text("Append-Only Custody Chain Log").wait_for(timeout=10000)

        # 5. Test Export Package Verification Button
        print("Testing Export Package Verification tool...", flush=True)
        verify_btn = page.get_by_role("button", name="Verify Export Package")
        verify_btn.click()
        page.get_by_text("Export Package Verification Result").wait_for(timeout=10000)

        # 6. Test Differential Analysis Sub-Tab
        print("Navigating to 'Differential Analysis' subtab...", flush=True)
        diff_subtab = page.get_by_role("button", name=re.compile(r"Differential Analysis", re.I))
        diff_subtab.click()
        page.get_by_text("Evasion & Untriggered Behavior Classification (USP7)").wait_for(timeout=10000)
        page.get_by_text("Normalized Profile Differences").wait_for(timeout=10000)

        # 7. Test Coverage Matrix Sub-Tab
        print("Navigating to 'Coverage Matrix' subtab...", flush=True)
        cov_subtab = page.get_by_role("button", name=re.compile(r"Coverage Matrix", re.I))
        cov_subtab.click()
        page.get_by_text("Forensic Investigation Coverage (USP8)").wait_for(timeout=10000)
        page.get_by_text("Ranked Recommended Next Authorized Tests").wait_for(timeout=10000)

        # 8. Test Evidence Replay Modal
        print("Testing Evidence Replay Modal...", flush=True)
        replay_btn = page.get_by_role("button", name="Request Evidence Replay")
        replay_btn.click()
        page.get_by_text("Request Evidence Replay").first.wait_for(timeout=5000)
        dispatch_btn = page.get_by_role("button", name="Dispatch Replay")
        dispatch_btn.click()
        page.wait_for_timeout(2000)

        # 9. Capture Desktop Screenshot
        desktop_shot = SCREENSHOTS / "phase10-forensic-chain-desktop.png"
        page.screenshot(path=str(desktop_shot), full_page=True)
        print(f"Captured Forensic Chain desktop screenshot: {desktop_shot}", flush=True)

        # 10. Mobile responsive verification
        print("Verifying mobile responsiveness...", flush=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(1000)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase10-forensic-chain-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"Captured Forensic Chain mobile screenshot: {mobile_shot}", flush=True)

        browser.close()

    print("=" * 70, flush=True)
    print("PASS Phase 10 browser UI smoke: Forensic Chain & Coverage verified successfully", flush=True)
    print("=" * 70, flush=True)
    import os
    os._exit(0)


if __name__ == "__main__":
    main()
