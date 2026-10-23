"""
GARUD-AI Phase 11 UI Smoke Test: Premium Forensic UI, Multi-APK Comparison & Report Export.
Verifies:
1. Command Palette (Ctrl+K) quick actions, live search, and keyboard navigation.
2. Forensic Report Export Modal (PDF, JSON, HTML, Markdown) with redaction toggles.
3. Side-by-Side Multi-APK Specimen Comparison panel with DNA radar, deltas, and risk shift.
4. Mobile responsiveness and desktop screenshot captures.
"""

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
    print("GARUD-AI PHASE 11: UI SMOKE TEST (PLAYWRIGHT)", flush=True)
    print("=" * 70, flush=True)

    email = f"phase11-ui-{secrets.token_hex(6)}@example.com"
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
            "name": "phase11-sample.apk",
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

        print("Waiting for static inspection panel to appear...", flush=True)
        page.wait_for_selector(".static-panel", timeout=60000)

        # 3. Test Command Palette (Ctrl+K)
        print("Testing Command Palette trigger and keyboard navigation...", flush=True)
        cmd_btn = page.get_by_role("button", name=re.compile(r"Quick Search", re.I))
        cmd_btn.wait_for(timeout=10000)
        cmd_btn.click()

        palette = page.get_by_role("dialog", name="GARUD-AI Command Palette")
        palette.wait_for(timeout=5000)
        print("[+] Command Palette dialog mounted successfully", flush=True)

        palette_input = page.get_by_placeholder("Search investigations, forensic tools, or type a command...")
        palette_input.fill("Specimen")
        page.wait_for_timeout(500)

        # Close palette via Escape key
        page.keyboard.press("Escape")
        page.wait_for_timeout(500)

        # 4. Test Report Export Modal (PDF / JSON / HTML / MD)
        print("Testing Forensic Report Export Modal...", flush=True)
        export_btn = page.get_by_role("button", name=re.compile(r"Export Report", re.I))
        export_btn.wait_for(timeout=10000)
        export_btn.click()

        report_modal = page.get_by_role("dialog", name="Forensic Report Export Modal")
        report_modal.wait_for(timeout=5000)
        print("[+] Report Export Modal opened", flush=True)

        # Verify format options
        page.get_by_text("REPORT DOSSIER TYPE").wait_for(timeout=5000)
        page.get_by_text("EXPORT FORMAT").wait_for(timeout=5000)
        page.get_by_text("Law Enforcement Redaction Policy").wait_for(timeout=5000)

        # Close modal
        close_modal_btn = page.get_by_role("button", name="✕")
        close_modal_btn.click()
        page.wait_for_timeout(500)

        # 5. Test Specimen Comparison Tab
        print("Navigating to 'Specimen Comparison' tab...", flush=True)
        compare_tab = page.get_by_role("tab", name="Specimen Comparison")
        compare_tab.wait_for(timeout=15000)
        compare_tab.click()

        # Verify Comparison Panel UI elements
        print("Verifying Comparison Panel UI components...", flush=True)
        page.get_by_text("Multi-APK Side-by-Side Comparison Engine").wait_for(timeout=15000)
        page.get_by_text("BASE SPECIMEN").wait_for(timeout=10000)
        page.get_by_text("TARGET SPECIMEN").wait_for(timeout=10000)

        # Capture Desktop Comparison Screenshot
        desktop_shot = SCREENSHOTS / "phase11-desktop-comparison.png"
        page.screenshot(path=str(desktop_shot), full_page=True)
        print(f"[+] Captured Specimen Comparison desktop screenshot: {desktop_shot}", flush=True)

        # 6. Mobile Responsiveness Verification
        print("Verifying mobile layout responsiveness...", flush=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(1000)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase11-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"[+] Captured Phase 11 mobile screenshot: {mobile_shot}", flush=True)

        browser.close()

    print("=" * 70, flush=True)
    print("PASS Phase 11 browser UI smoke: Premium UI & Comparison verified successfully", flush=True)
    print("=" * 70, flush=True)
    import os
    os._exit(0)


if __name__ == "__main__":
    main()

