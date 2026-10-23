# GARUD-AI Isolated Linux/KVM Dynamic Runner Setup Guide

This guide describes how to configure the isolated dynamic behavioral analysis runner on a dedicated Linux host with hardware virtualization (`/dev/kvm`).

---

## 1. Safety Architecture & Architectural Decoupling

In GARUD-AI, the dynamic malware analysis runner is **completely decoupled** from the web and API stack:

```
[Windows 11 / Cloud API Host]             [Dedicated Linux/KVM Host]
  RUNNER_ENABLED=false (default)              Hardware Virtualization (/dev/kvm)
  Static Analysis & RAG                       Android SDK + Headless Emulator
  Append-Only Custody Chain                   Strict Egress Blocking (iptables)
          ^                                               |
          |====== Encrypted mTLS Gateway / Shared Key =====|
```

### Why `RUNNER_ENABLED=false` on Windows 11:
- Running untrusted malware APKs in uncontained Windows containers poses grave security risks.
- Type-2 hypervisors on consumer Windows lack nested hardware KVM acceleration required for stable, isolated Android emulation.
- GARUD-AI adheres to strict forensic honesty: **we never claim dynamic execution on unsupported hosts**, and offline runner checks are transparently reported in the coverage denominator.

---

## 2. Dedicated Linux Runner Host Requirements

1. **Host OS:** Ubuntu 22.04 LTS or 24.04 LTS (x86_64).
2. **CPU:** Intel Core/Xeon with VT-x enabled, or AMD Ryzen/EPYC with AMD-V enabled in BIOS.
3. **RAM:** 16 GB+ recommended.
4. **Storage:** 50 GB+ SSD for Android Virtual Device (AVD) system images.

---

## 3. Step-by-Step Linux Setup Procedure

### Step 1: Verify Hardware Virtualization Support
Run on the Linux host:
```bash
# Check CPU virtualization flags
egrep -c '(vmx|svm)' /proc/cpuinfo
# (Must return >= 1)

# Verify /dev/kvm device node
ls -l /dev/kvm
# (Must show crw-rw---- 1 root kvm ...)

# Add runner user to kvm group
sudo usermod -aG kvm $USER
```

### Step 2: Install Android Command-Line Tools & System Image
```bash
sudo apt-get update && sudo apt-get install -y openjdk-17-jdk unzip qemu-kvm libvirt-daemon-system

# Download Command-Line Tools
mkdir -p /opt/android-sdk/cmdline-tools
wget https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip
unzip commandlinetools-linux-*.zip -d /opt/android-sdk/cmdline-tools
mv /opt/android-sdk/cmdline-tools/cmdline-tools /opt/android-sdk/cmdline-tools/latest

export ANDROID_HOME=/opt/android-sdk
export PATH=$PATH:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator

# Accept licenses and install platform tools
sdkmanager --licenses
sdkmanager "platform-tools" "emulator" "system-images;android-30;google_apis;x86_64"

# Create clean virtual device
avdmanager create avd -n garud_sandbox_api30 -k "system-images;android-30;google_apis;x86_64" --device "pixel_4"
```

### Step 3: Configure Network Egress Isolation (Firewall)
Prevent live C2 communication or botnet traffic from escaping the emulator:
```bash
# Block all outgoing traffic from emulator UID except DNS to local resolver
sudo iptables -A OUTPUT -m owner --uid-owner sandbox -d 10.0.0.0/8 -j ACCEPT
sudo iptables -A OUTPUT -m owner --uid-owner sandbox -j DROP
```

### Step 4: Configure mTLS / Shared Key Gateway
On the primary GARUD-AI server, configure runner credentials in `.env`:
```bash
RUNNER_ENABLED=true
RUNNER_SHARED_KEY=<secure_generated_hex_key>
RUNNER_LEASE_KEY=<secure_generated_hex_key>
RUNNER_GATEWAY_BIND=0.0.0.0
```

### Step 5: Verify Runner Connectivity
From the primary API host, execute the runner smoke test:
```bash
python tests/phase04_smoke.py
```
When online, the runner receives APK payloads via secure mTLS streaming, executes 180-second instrumentation sessions within snapshot-reverted AVDs, captures Frida API traces and network PCAPs, and posts encrypted artifacts back to the custody chain.

