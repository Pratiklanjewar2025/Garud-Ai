"""Core-only Phase 04 smoke. No APK is executed and no runtime evidence is fabricated."""
from phase01_smoke import account, check, fixture, request, upload


def main():
    owner, outsider = account()["access_token"], account()["access_token"]
    status, created = upload(fixture(), "phase04-synthetic.apk", owner)
    check(status == 202, "synthetic case intake accepted")
    investigation = created["data"]["investigation_id"]
    path = f"/api/v1/investigations/{investigation}"
    check(request("GET", path + "/timeline")[0] == 401, "anonymous timeline denied")
    check(request("GET", path + "/timeline", token=outsider)[0] == 404, "cross-user timeline denied")
    state, body = request("GET", path + "/timeline", token=owner)
    view = body["data"]
    check(state == 200 and view["status"] == "unsupported" and not view["runner_available"],
          "unconfigured runner reported as unsupported")
    check(view["events"] == [] and view["network"] == [], "no synthetic runtime observations exposed")
    check(request("POST", path + "/dynamic", token=outsider,
                  headers={"Idempotency-Key": "cross-user"})[0] == 404, "cross-user queue denied")
    state, body = request("POST", path + "/dynamic", token=owner,
                          headers={"Idempotency-Key": "unavailable-runner"})
    check(state == 503 and body["code"] == "RUNNER_UNAVAILABLE", "runtime queue fails closed without runner")
    state, _ = request("POST", "/api/v1/internal/runner/lease", body=b"{}",
                       content_type="application/json")
    check(state == 404, "public proxy does not expose runner RPC")
    print("PASS Phase 04 core-only Docker smoke; no dynamic execution performed")


if __name__ == "__main__":
    main()
