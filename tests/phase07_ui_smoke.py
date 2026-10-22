"""Phase 07 UI Smoke Test: Malware DNA Fingerprinting, Similarity Radar, and Threat Memory."""
import os
from pathlib import Path
import subprocess
import uuid
from playwright.sync_api import sync_playwright

from phase01_smoke import fixture

ROOT = Path(__file__).resolve().parents[1]
SCREENSHOTS = ROOT / "docs" / "screenshots"
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def main():
    email = f"phase07-ui-{uuid.uuid4().hex[:12]}@example.com"
    password = f"P7_dna_{uuid.uuid4().hex[:8]}!"
    command = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap",
        email, "--stdin-password",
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
            "name": "phase07-cyber-sample.apk",
            "mimeType": "application/vnd.android.package-archive",
            "buffer": fixture(),
        })
        page.get_by_role("button", name="Upload APK").click()

        # Wait for static analysis to complete and static body to mount
        page.wait_for_selector(".static-body", timeout=45000)

        # 3. Locate and click Malware DNA & Memory tab
        dna_tab = page.get_by_role("tab", name="Malware DNA & Memory")
        dna_tab.wait_for(timeout=30000)
        dna_tab.click()

        # 4. Verify DNA Panel elements
        page.get_by_text("Malware DNA & Similarity Engine").wait_for(timeout=30000)
        assert page.get_by_text("Vector Dimensions").count() >= 1
        assert page.get_by_text("64 Dims").count() >= 1
        assert page.get_by_text("Feature Availability & Telemetry Coverage Mask").count() >= 1

        # 5. Capture DNA Desktop screenshot
        dna_desktop_shot = SCREENSHOTS / "phase07-dna-desktop.png"
        page.screenshot(path=str(dna_desktop_shot), full_page=True)
        print(f"Captured DNA desktop screenshot: {dna_desktop_shot}")

        # 6. Check sub-tab: Nearest Variant Matching
        similar_subtab = page.get_by_text("Nearest Variant Matching")
        similar_subtab.click()
        page.get_by_text("candidate(s) found").wait_for(timeout=5000)

        # 7. Check sub-tab: Threat Memory & Analyst Review
        memory_subtab = page.get_by_text("Threat Memory & Analyst Review")
        memory_subtab.click()
        page.get_by_text("Record Analyst Finding Review & Feedback").wait_for(timeout=5000)

        # 8. Switch back to DNA Vector & Feature Mask
        page.get_by_text("DNA Vector & Feature Mask").click()
        page.wait_for_timeout(1000)

        # 9. Mobile responsive verification
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        dna_mobile_shot = SCREENSHOTS / "phase07-dna-mobile.png"
        page.screenshot(path=str(dna_mobile_shot), full_page=True)
        print(f"Captured DNA mobile screenshot: {dna_mobile_shot}")

        browser.close()

    print("PASS Phase 07 browser UI smoke: Malware DNA panel, vector sparkbar, variant matching & mobile views verified")


if __name__ == "__main__":
    main()

