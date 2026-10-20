"""Browser QA: python tests/phase02_ui_smoke.py tests/fixtures/fdroid-1.23.2.apk"""
import secrets
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
SCREENSHOTS = ROOT / "docs/screenshots"


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    email, password = f"phase02-ui-{secrets.token_hex(6)}@example.com", secrets.token_urlsafe(24)
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password"]
    subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=str(EDGE), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 950}, device_scale_factor=1)
        page.goto("http://127.0.0.1:4173", wait_until="networkidle")
        page.get_by_label("Email").fill(email); page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()
        page.get_by_text("New APK intake").wait_for(timeout=10000)
        page.get_by_label("Case title").fill("F-Droid static fixture")
        page.get_by_label("Authorized APK").set_input_files(str(path))
        page.get_by_role("button", name="Upload APK").click()
        page.get_by_text("F-Droid", exact=True).wait_for(timeout=120000)
        page.get_by_role("tab", name="Permissions").click()
        page.get_by_text("android.permission.INTERNET", exact=True).wait_for(timeout=10000)
        page.get_by_role("tab", name="Signing").click()
        page.get_by_text("Signature verification: valid", exact=True).wait_for(timeout=10000)
        page.get_by_role("tab", name="Findings").click()
        page.get_by_text("Exported activity", exact=False).first.wait_for(timeout=10000)
        page.screenshot(path=str(SCREENSHOTS / "phase02-static-desktop.png"), full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        page.screenshot(path=str(SCREENSHOTS / "phase02-static-mobile.png"), full_page=True)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout overflows"
        print("PASS browser login, real APK upload, permissions, signing, findings, responsive layout")
        browser.close()


if __name__ == "__main__":
    main()
