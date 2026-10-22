"""Phase 08 UI Smoke Test: Cybersecurity RAG, Multi-Agent Investigation, Threat Attribution & Interactive Q&A."""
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
    email = f"phase08-ui-{uuid.uuid4().hex[:12]}@example.com"
    password = f"P8_rag_{uuid.uuid4().hex[:8]}!"
    command = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap",
        email, "--stdin-password",
    ]
    subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)

    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        raw_apk = apk_path.read_bytes()
        apk_name = "fdroid-1.23.2.apk"
    else:
        raw_apk = fixture()
        apk_name = "phase08-sample.apk"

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
            "name": apk_name,
            "mimeType": "application/vnd.android.package-archive",
            "buffer": raw_apk,
        })
        page.get_by_role("button", name="Upload APK").click()

        # Wait for static analysis to complete and static body to mount
        print("Waiting for static analysis to complete and .static-body to mount...")
        page.wait_for_selector(".static-body", timeout=45000)

        # 3. Locate and click AI Investigation tab
        ai_tab = page.get_by_role("tab", name="AI Investigation & Attribution")
        ai_tab.wait_for(timeout=30000)
        ai_tab.click()

        # 4. Verify AI Investigation Panel elements
        print("Waiting for AI Investigation Panel elements...")
        page.get_by_role("heading", name="Multi-Agent Cybersecurity Investigation & Attribution").wait_for(timeout=30000)
        page.get_by_text("Attributed Actor").wait_for(timeout=10000)
        page.get_by_text("Grounded Claims").wait_for(timeout=10000)

        # 5. Capture AI Investigation Desktop screenshot
        desktop_shot = SCREENSHOTS / "phase08-ai-investigation-desktop.png"
        page.screenshot(path=str(desktop_shot), full_page=True)
        print(f"Captured AI investigation desktop screenshot: {desktop_shot}")

        # 6. Check sub-tab: Threat Actor Attribution & Campaigns
        attr_subtab = page.get_by_text("Threat Actor Attribution & Campaigns")
        attr_subtab.click()
        page.get_by_text("THREAT ACTOR DOSSIER ATTRIBUTION").wait_for(timeout=5000)

        # 7. Check sub-tab: Interactive Cybersecurity Q&A (RAG)
        qa_subtab = page.get_by_text("Interactive Cybersecurity Q&A (RAG)")
        qa_subtab.click()
        page.get_by_text("Interactive Evidence-Grounded Q&A (RAG)").wait_for(timeout=5000)
        page.get_by_placeholder("Ask a technical or forensic question regarding this APK...").fill("What static findings and permissions were detected?")
        page.get_by_role("button", name="Submit Query").click()
        page.wait_for_timeout(3000)

        # 8. Mobile responsive verification
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase08-ai-investigation-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"Captured AI investigation mobile screenshot: {mobile_shot}")

        browser.close()

    print("PASS Phase 08 browser UI smoke: Multi-agent investigation panel, threat actor card, interactive Q&A & mobile views verified")


if __name__ == "__main__":
    main()

