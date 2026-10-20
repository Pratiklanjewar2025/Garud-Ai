"""Deterministic permission categories, not a malware classification."""
SENSITIVE = {
    "READ_SMS": "messaging", "RECEIVE_SMS": "messaging", "SEND_SMS": "messaging",
    "READ_CONTACTS": "personal_data", "READ_CALL_LOG": "personal_data",
    "ACCESS_FINE_LOCATION": "location", "ACCESS_COARSE_LOCATION": "location",
    "RECORD_AUDIO": "sensor", "CAMERA": "sensor", "READ_PHONE_STATE": "device",
    "QUERY_ALL_PACKAGES": "app_inventory", "SYSTEM_ALERT_WINDOW": "overlay",
    "REQUEST_INSTALL_PACKAGES": "install", "BIND_ACCESSIBILITY_SERVICE": "accessibility",
}


def classify(permissions):
    result = []
    for item in permissions:
        short = item["name"].rsplit(".", 1)[-1]
        category = SENSITIVE.get(short, "network" if short == "INTERNET" else "other")
        result.append({**item, "category": category, "sensitive": short in SENSITIVE})
    return sorted(result, key=lambda item: (item["category"], item["name"]))
