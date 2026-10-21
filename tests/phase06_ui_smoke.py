"""Browser check of Phase 06 Threat Intelligence, MITRE ATT&CK Matrix, AI Reports and responsive UI."""
import io
import secrets
import subprocess
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
SCREENSHOTS = ROOT / "docs/screenshots"


def fixture():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        archive.writestr("classes.dex", b"dex\n035\0synthetic")
    return stream.getvalue()


def main():
    email = f"phase06-ui-{secrets.token_hex(6)}@example.com"
    password = secrets.token_urlsafe(24)
    command = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password",
    ]
    subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(EDGE), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 950})
        page.goto("http://127.0.0.1:4173", wait_until="networkidle")

        # 1. Sign in
        page.get_by_label("Email").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()

        # 2. Upload APK
        page.get_by_label("Authorized APK").set_input_files({
            "name": "phase06-cyber-sample.apk",
            "mimeType": "application/vnd.android.package-archive",
            "buffer": fixture(),
        })
        page.get_by_role("button", name="Upload APK").click()

        # 3. Locate and click Threat Intel & ATT&CK tab
        intel_tab = page.get_by_role("tab", name="Threat Intel & ATT&CK")
        intel_tab.wait_for(timeout=30000)
        intel_tab.click()

        # 4. Verify Threat Intel Panel elements
        page.get_by_text("Threat Intelligence & Forensic Mapping").wait_for(timeout=15000)
        assert page.get_by_text("Total Indicators").count() >= 1
        assert page.get_by_text("ATT&CK Tactics").count() >= 1

        # Check sub-tab: Indicators of Compromise
        iocs_subtab = page.get_by_text("Indicators of Compromise")
        iocs_subtab.click()
        page.get_by_text("Indicator Value").wait_for(timeout=5000)

        # 5. Capture Threat Intel Desktop screenshot
        threat_desktop_shot = SCREENSHOTS / "phase06-threat-intel-desktop.png"
        page.screenshot(path=str(threat_desktop_shot), full_page=True)
        print(f"Captured Threat Intel desktop screenshot: {threat_desktop_shot}")

        # 6. Locate and click AI Reports & Risk tab
        reports_tab = page.get_by_role("tab", name="AI Reports & Risk")
        reports_tab.wait_for(timeout=10000)
        reports_tab.click()

        # 7. Verify AI Reports Panel elements
        page.get_by_text("Deterministic Malware Risk Score").wait_for(timeout=15000)
        page.get_by_text("Evidence-Grounded Threat Analysis").wait_for(timeout=15000)
        assert page.get_by_text("Generate Forensic Report").count() >= 1

        # Generate a report via UI
        page.get_by_role("button", name="Generate Forensic Report").click()
        page.wait_for_timeout(3000)

        # 8. Capture AI Report Desktop screenshot
        report_desktop_shot = SCREENSHOTS / "phase06-ai-report-desktop.png"
        page.screenshot(path=str(report_desktop_shot), full_page=True)
        print(f"Captured AI Report desktop screenshot: {report_desktop_shot}")

        # 9. Mobile responsive verification
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase06-ai-report-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"Captured mobile screenshot: {mobile_shot}")

        browser.close()

    print("PASS Phase 06 browser UI smoke: Threat Intel panel, ATT&CK Matrix, AI Reports & responsive views verified")


if __name__ == "__main__":
    main()
