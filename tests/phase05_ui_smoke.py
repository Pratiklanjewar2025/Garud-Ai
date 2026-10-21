"""Browser check of Phase 05 Digital Twin UI panel, state graph, and responsive layout."""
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
    email = f"phase05-ui-{secrets.token_hex(6)}@example.com"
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
            "name": "digital-twin-sample.apk",
            "mimeType": "application/vnd.android.package-archive",
            "buffer": fixture(),
        })
        page.get_by_role("button", name="Upload APK").click()

        # 3. Locate Digital Twin tab
        twin_tab = page.get_by_role("tab", name="Digital Twin")
        twin_tab.wait_for(timeout=30000)
        twin_tab.click()

        # 4. Verify Digital Twin panel elements
        page.get_by_text("UI State Transition & Replay").wait_for(timeout=15000)
        assert page.get_by_text("APK DIGITAL TWIN · USP2 SIMULATION ENGINE").count() >= 1
        assert page.get_by_text("Visited Screens").count() >= 1
        assert page.get_by_text("State Transitions").count() >= 1

        # 5. Check sub-tabs navigation
        # Accessible view
        accessible_btn = page.get_by_role("tab", name="Accessible View")
        accessible_btn.click()
        page.get_by_text("Declared UI States").wait_for(timeout=5000)

        # Back to State Graph
        graph_btn = page.get_by_role("tab", name="State Graph")
        graph_btn.click()

        # 6. Desktop screenshot
        desktop_shot = SCREENSHOTS / "phase05-digital-twin-desktop.png"
        page.screenshot(path=str(desktop_shot), full_page=True)
        print(f"Captured desktop screenshot: {desktop_shot}")

        # 7. Mobile responsive verification
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "mobile layout horizontally overflows"
        mobile_shot = SCREENSHOTS / "phase05-digital-twin-mobile.png"
        page.screenshot(path=str(mobile_shot), full_page=True)
        print(f"Captured mobile screenshot: {mobile_shot}")

        browser.close()

    print("PASS Phase 05 browser UI smoke: Digital Twin panel, sub-tabs, and responsive layouts verified")


if __name__ == "__main__":
    main()

