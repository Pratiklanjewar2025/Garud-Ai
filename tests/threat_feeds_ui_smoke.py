"""UI Smoke Test for Live Threat Feeds and Expanded Threat Memory Bank."""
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
    print("GARUD-AI: THREAT FEEDS & THREAT MEMORY UI SMOKE TEST (PLAYWRIGHT)", flush=True)
    print("=" * 70, flush=True)

    email = f"threat-feeds-ui-{secrets.token_hex(6)}@example.com"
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

    upload_arg = {
        "name": "threat-feeds-ui-sample.apk",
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

        # 3. Locate and click 'Threat Feeds & Memory' tab
        print("Navigating to 'Threat Feeds & Memory' tab...", flush=True)
        feeds_tab = page.get_by_role("tab", name="Threat Feeds & Memory")
        feeds_tab.wait_for(timeout=30000)
        feeds_tab.click()

        # 4. Verify panel rendered
        print("Verifying Threat Feeds & Threat Memory UI components...", flush=True)
        page.wait_for_selector(".threat-feed-panel", timeout=20000)
        assert page.get_by_text("Live Threat Intelligence & Continuous Threat Memory").is_visible(), "Title visible"
        assert page.get_by_text("Specimen Global Threat Feed Matches").is_visible(), "Feed matches visible"
        assert page.get_by_text("Threat Memory Knowledge Bank (pgvector 64-D)").is_visible(), "Memory bank visible"
        print("  [+] Threat Feed Panel UI elements verified successfully.", flush=True)

        # 5. Open Learn Modal
        print("Opening 'Learn into Threat Memory' modal...", flush=True)
        page.get_by_role("button", name="+ Learn into Threat Memory").click()
        page.wait_for_selector("text=Commit Specimen to Threat Memory Bank", timeout=10000)
        page.get_by_placeholder("e.g. FluBot, SharkBot").fill("SharkBot")
        page.get_by_placeholder("e.g. TA-COBALT, Sandworm").fill("TA-COBALT")
        page.get_by_role("button", name="Commit Specimen").click()

        page.wait_for_selector("text=Investigation committed to Threat Memory Bank", timeout=15000)
        print("  [+] Specimen committed into Threat Memory Bank with custody event.", flush=True)

        # 6. Capture Desktop Screenshot
        desktop_png = SCREENSHOTS / "threat-feeds-memory-desktop.png"
        page.screenshot(path=str(desktop_png), full_page=True)
        print(f"  [+] Desktop screenshot captured: {desktop_png}", flush=True)

        # 7. Mobile Viewport Screenshot
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(1000)
        mobile_png = SCREENSHOTS / "threat-feeds-memory-mobile.png"
        page.screenshot(path=str(mobile_png), full_page=True)
        print(f"  [+] Mobile screenshot captured: {mobile_png}", flush=True)

        browser.close()

    print("\n" + "=" * 70, flush=True)
    print("ALL THREAT FEEDS & MEMORY UI PLAYWRIGHT TESTS PASSED [100%]", flush=True)
    print("=" * 70, flush=True)


if __name__ == "__main__":
    main()
