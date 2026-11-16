# ewifi: Enterprise Wi-Fi provisioning for Android over ADB

Configure **WPA2/WPA3-Enterprise Wi-Fi (EAP-PEAP, EAP-TTLS, EAP-TLS)** on Android phones
from a Linux machine (for example a LANforge system) over USB/ADB.

- A Python script on Linux (`wifi_provision.py`) sends the configuration.
- A small Android agent app (`agent/ewifi-agent.apk`) saves it using the official Android Wi-Fi APIs.
- No UI automation, no root, no hidden APIs, **no Device Owner needed** (phones keep their accounts).
- Server certificate validation is always on (CA certificate + server name).
- Separate results for "profile saved" and "phone actually logged in", plus JSON/CSV reports.

---

## Contents

1. [How it works](#1-how-it-works)
2. [Supported Android versions](#2-supported-android-versions)
3. [Requirements](#3-requirements)
4. [Repository layout](#4-repository-layout)
5. [Quick start](#5-quick-start)
6. [Profiles (JSON)](#6-profiles-json)
7. [Commands](#7-commands)
8. [Results](#8-results)
9. [Using it from Python](#9-using-it-from-python)
10. [Protocol details](#10-protocol-details)
11. [Android APIs used](#11-android-apis-used)
12. [Security](#12-security)
13. [Limitations](#13-limitations)
14. [Troubleshooting](#14-troubleshooting)
15. [Rebuilding the APK](#15-rebuilding-the-apk)

---

## 1. How it works

```
 Linux (LANforge)                                    Android phone
 ────────────────                                    ─────────────
 wifi_provision.py                                   ewifi agent (com.enterprise.wifilite)
   1. read profile JSON
   2. check + load certificates
   3. build request JSON
   4. adb push request file   ──── USB / ADB ────►  app's private inbox folder
   5. adb shell am broadcast  ──── USB / ADB ────►  CommandReceiver → Agent
                                                       6. read + delete request file
                                                       7. build WifiEnterpriseConfig
                                                       8. WifiManager.addNetwork / updateNetwork
   9. JSON result (base64)    ◄─── USB / ADB ────────┘
  10. adb shell rm request file
  11. poll status + Wi-Fi logs until logged in / failed
  12. print table, write JSON + CSV report
```

**Why no Device Owner is needed:** since Android 10, `WifiManager.addNetwork`,
`updateNetwork` and `removeNetwork` are blocked only for apps that *target* Android 10 or
newer (targetSdk 29+). The agent targets **API 28**, so Android applies its documented
legacy behaviour and lets the agent manage the networks it creates. If the agent *is* made
Device Owner (optional), it works the same way.

---

## 2. Supported Android versions

| Android | API | PEAP / TTLS / TLS (WPA2-Enterprise) | WPA3-Enterprise | WPA3-Enterprise 192-bit |
|---|---|:-:|:-:|:-:|
| 9 and older | ≤ 28 | ❌ (agent does not install) | ❌ | ❌ |
| 10 | 29 | ✅ | ❌ | ❌ |
| 11 | 30 | ✅ | ❌ | ❌ |
| 12 / 12L | 31 / 32 | ✅ | ✅ | ✅ if the phone supports it |
| 13 | 33 | ✅ | ✅ | ✅ if the phone supports it |
| 14 | 34 | ✅ | ✅ | ✅ if the phone supports it |
| 15 / 16 | 35 / 36 | ✅ | ✅ | ✅ if the phone supports it |

Unsupported combinations (for example WPA3 on Android 10) are rejected with a clear error;
nothing is saved.

Verified on Android 10 and Android 14 emulators. Real-phone and live RADIUS testing is in
progress.

---

## 3. Requirements

**Linux machine** (the LANforge box works as is):
- `adb` (Android platform-tools)
- Python 3.8+
- `cryptography` Python package: `python3 -m pip install --user cryptography`

**Each phone:**
- Android 10 or newer
- Developer options → **USB debugging** ON, and the computer authorised (tap *Allow* on the phone)
- vivo / Xiaomi / OPPO: also enable **Install via USB** and, if present, **USB debugging (Security settings)**

**Network:**
- An access point broadcasting an enterprise (802.1X) SSID
- A RADIUS server (FreeRADIUS, NPS, ISE, …) with a test user (PEAP/TTLS) or client certificate (TLS)
- The RADIUS **CA certificate** file

---

## 4. Repository layout

```
ewifi-lite/
├── wifi_provision.py          # the whole Linux side (CLI + importable functions)
├── profiles/
│   ├── peap.json              # PEAP / MSCHAPv2 example
│   ├── ttls.json              # TTLS / PAP example
│   └── tls.json               # EAP-TLS example (client certificate)
├── certs/                     # put radius-ca.pem (and client.p12 for TLS) here; not committed
└── agent/
    ├── ewifi-agent.apk        # prebuilt agent: install this
    ├── src/main/java/com/enterprise/wifilite/Agent.kt   # the whole agent (one file)
    ├── src/main/AndroidManifest.xml
    ├── src/main/res/xml/device_admin.xml
    ├── build.gradle.kts, settings.gradle.kts, gradlew, gradle/   # only to rebuild the APK
```

---

## 5. Quick start

Run everything on the Linux machine the phones are plugged into.

### 5.1 Get the tool

```bash
git clone <your-repo-url> ewifi-lite
cd ewifi-lite
python3 -m pip install --user cryptography
```

### 5.2 Find the phones

```bash
python3 wifi_provision.py devices
```

```
SERIAL            STATE   MANUFACTURER  MODEL     ANDROID_VERSION  API_LEVEL  SUPPORTED  AGENT_INSTALLED  DEVICE_OWNER
10BDBT061N00110   device  vivo          V2252     13               33         yes        no               -
3200f8664a91a5e9  device  samsung       SM-A750F  10               29         yes        no               -
```

`STATE` must be `device`. `unauthorized` means you need to tap *Allow* on the phone.

### 5.3 Install the agent

```bash
python3 wifi_provision.py install --all                      # or: --serial <SERIAL>
```

This runs `adb install` and grants location permission. Android requires location
permission before an app can list saved networks or read the connected SSID.

### 5.4 Copy the RADIUS certificates (FreeRADIUS on the same box)

```bash
sudo cp /etc/raddb/certs/ca.pem     certs/radius-ca.pem
sudo cp /etc/raddb/certs/client.p12 certs/client.p12         # only for EAP-TLS
sudo chown $USER certs/*
```

### 5.5 Edit a profile

Set the values described in [section 6](#6-profiles-json). At minimum, replace `CHANGE_ME`.

### 5.6 Provision

```bash
python3 wifi_provision.py configure --config profiles/peap.json --serial <SERIAL>
python3 wifi_provision.py configure --config profiles/ttls.json --all
python3 wifi_provision.py configure --config profiles/tls.json  --all
```

Run all three methods on all phones in one go:

```bash
for p in peap ttls tls; do
  echo "===== $p ====="
  python3 wifi_provision.py configure --config profiles/$p.json --all
done
```

All three examples use the same SSID, and a phone keeps one profile per SSID. So this is a
test sequence: each run replaces the previous profile, and the last one (TLS) stays saved.

---

## 6. Profiles (JSON)

Relative paths in a profile are relative to the `profiles/` folder, so
`../certs/radius-ca.pem` means `ewifi-lite/certs/radius-ca.pem`.

### 6.1 Fields

| Field | Required for | What it is | Where to find it (FreeRADIUS) |
|---|---|---|---|
| `ssid` | all | Wi-Fi network name | AP configuration |
| `eap_method` | all | `PEAP`, `TTLS` or `TLS` | Methods enabled in `/etc/raddb/mods-enabled/eap` |
| `identity` | all | Username (PEAP/TTLS) or client certificate name (TLS) | PEAP/TTLS: `sudo grep -i password /etc/raddb/mods-config/files/authorize` → `testuser Cleartext-Password := "…"`. TLS: `sudo openssl x509 -in /etc/raddb/certs/client.pem -noout -subject` → `CN = …` |
| `ca_certificate` | all | CA that signed the RADIUS server certificate | `/etc/raddb/certs/ca.pem` → copy to `certs/radius-ca.pem` |
| `domain_suffix_match` | all | Name the RADIUS server certificate must carry | `sudo openssl x509 -in /etc/raddb/certs/server.pem -noout -subject -ext subjectAltName` → the `DNS:` value, or the `CN =` value if there is no `DNS:` entry |
| `phase2_method` | PEAP, TTLS | Inner login method | PEAP: `MSCHAPV2` or `GTC`. TTLS: `PAP`, `MSCHAP`, `MSCHAPV2` or `GTC` |
| `password` | PEAP, TTLS | User's password | Same `authorize` line as `identity` |
| `client_certificate` | TLS | Client certificate + key (`.p12`/`.pfx`, or PEM + `client_private_key`) | `/etc/raddb/certs/client.p12` → copy to `certs/client.p12` |
| `client_certificate_password` | TLS (if the `.p12` has one) | Password of the `.p12` | `sudo grep PASSWORD_CLIENT /etc/raddb/certs/passwords.mk`. The quotes there are not part of the password |
| `client_private_key` | TLS with PEM | Private key file for a PEM `client_certificate` | — |

**Optional fields**

| Field | Default | Meaning |
|---|---|---|
| `security` | `WPA2-ENTERPRISE` | Must match the AP. `WPA3-ENTERPRISE`, `WPA3-ENTERPRISE-192` need Android 12+ |
| `anonymous_identity` | none | Outer identity sent before the encrypted tunnel, e.g. `anonymous` |
| `auto_connect` | `true` | Phone joins this network automatically |
| `connect_now` | `true` | Try to connect right after saving |
| `verify_connection` | `true` | Wait and report whether the login succeeded |
| `connection_timeout_s` | `45` | Seconds to wait for the login |
| `hidden_ssid` | `false` | `true` if the AP doesn't broadcast the SSID |
| `alt_subject_match` | none | Extra server-name check, e.g. `DNS:radius.example.com` |

Passwords can also be read from an environment variable or a file instead of being written
in the profile: use `password_env` / `password_file` (and
`client_certificate_password_env` / `_file`).

**Not allowed:** a profile without `ca_certificate` or `domain_suffix_match` (server
validation can't be disabled), `phase2_method` or `password` with TLS, and EAP methods
other than PEAP/TTLS/TLS.

### 6.2 Examples

**PEAP** (`profiles/peap.json`)
```json
{
  "ssid": "netgear-eap1",
  "security": "WPA2-ENTERPRISE",
  "eap_method": "PEAP",
  "phase2_method": "MSCHAPV2",
  "identity": "testuser",
  "anonymous_identity": "anonymous",
  "password": "CHANGE_ME",
  "ca_certificate": "../certs/radius-ca.pem",
  "domain_suffix_match": "Candela - SERVER",
  "auto_connect": true,
  "connection_timeout_s": 45
}
```

**TTLS** (`profiles/ttls.json`)
```json
{
  "ssid": "netgear-eap1",
  "security": "WPA2-ENTERPRISE",
  "eap_method": "TTLS",
  "phase2_method": "PAP",
  "identity": "testuser",
  "anonymous_identity": "anonymous",
  "password": "CHANGE_ME",
  "ca_certificate": "../certs/radius-ca.pem",
  "domain_suffix_match": "Candela - SERVER",
  "auto_connect": true,
  "connection_timeout_s": 45
}
```

**TLS** (`profiles/tls.json`)
```json
{
  "ssid": "netgear-eap1",
  "security": "WPA2-ENTERPRISE",
  "eap_method": "TLS",
  "identity": "Candela - CLIENT",
  "ca_certificate": "../certs/radius-ca.pem",
  "domain_suffix_match": "Candela - SERVER",
  "client_certificate": "../certs/client.p12",
  "client_certificate_password": "CHANGE_ME",
  "auto_connect": true,
  "connection_timeout_s": 45
}
```

The examples use the LANforge FreeRADIUS defaults: server certificate `CN = Candela - SERVER`
(it has no `DNS:` entry, so the full name is matched exactly) and client certificate
`CN = Candela - CLIENT`.

---

## 7. Commands

```bash
python3 wifi_provision.py devices                                   # list phones
python3 wifi_provision.py install   [--serial S | --all]            # install / update the agent
python3 wifi_provision.py configure --config FILE [--serial S | --all] [--no-verify] [--report-dir DIR]
python3 wifi_provision.py status    [--serial S | --all] [--ssid SSID]
python3 wifi_provision.py remove    --ssid SSID [--serial S | --all]
python3 wifi_provision.py set-owner    [--serial S | --all]         # optional; needs a phone without accounts
python3 wifi_provision.py remove-owner [--serial S | --all] [--uninstall]
```

- `--serial` can be repeated. With one phone connected, it can be omitted.
- `--no-verify` saves the profile without waiting for the login.
- Set `ADB=/path/to/adb` if `adb` is not on the PATH.

Exit codes: `0` success · `1` at least one phone failed · `2` profile/certificate error
(nothing sent to any phone) · `3` environment problem (no adb, no phones).

---

## 8. Results

```
SERIAL            MODEL     API_LEVEL  EAP_METHOD  PROVISIONING_STATUS  ACTION  CONNECTION_STATUS  ERROR_CODE  DURATION_S
3200f8664a91a5e9  SM-A750F  29         PEAP        APPLIED              added   CONNECTED          -           9.8
```

Two separate results:

* **`PROVISIONING_STATUS`**: did Android save the profile? (`APPLIED` / `FAILED`; for
  remove: `REMOVED` / `NOT_PRESENT`)
* **`CONNECTION_STATUS`**: did the phone actually log in?

| CONNECTION_STATUS | Meaning |
|---|---|
| `CONNECTED` | Logged in (802.1X/EAP succeeded, supplicant `COMPLETED`) |
| `AUTH_FAILED` | Wrong identity/password/`phase2_method`, client certificate rejected, or RADIUS rejected the user |
| `SERVER_CERT_REJECTED` | Phone rejected the RADIUS certificate: wrong CA, wrong `domain_suffix_match`, or expired |
| `NOT_CONNECTED` | No result within the timeout: SSID not visible, or AP not reaching RADIUS |
| `WIFI_DISABLED` | Wi-Fi is off on the phone |
| `DEVICE_DISCONNECTED` | Phone dropped off USB during the check |
| `NOT_VERIFIED` | Verification skipped (`--no-verify`, or `auto_connect`/`connect_now` false) |

`ACTION` is `added` (new profile), `updated` (same SSID and method), or `replaced` (EAP
method changed, so the old profile was removed first).

Every `configure` and `remove` writes `reports/<name>-<date>.json` and `.csv` with: serial,
manufacturer, model, Android version, API level, SSID, security, EAP method, phase 2,
provisioning status, action, network ID, connection status and detail, error code and
message, warnings, timestamp, duration. Passwords and keys never appear in reports.

---

## 9. Using it from Python

```python
import sys
sys.path.insert(0, "/home/lanforge/ewifi-lite")
from wifi_provision import configure_enterprise_wifi, remove_enterprise_wifi, get_enterprise_wifi_status

r = configure_enterprise_wifi("3200f8664a91a5e9", "/home/lanforge/ewifi-lite/profiles/peap.json")
print(r["provisioning_status"], r["connection_status"], r.get("error_message"))

status = get_enterprise_wifi_status("3200f8664a91a5e9", ssid="netgear-eap1")
remove_enterprise_wifi("3200f8664a91a5e9", "netgear-eap1")
```

The functions return plain dicts and have no LANforge dependency.

---

## 10. Protocol details

### Commands

| op | Parameter | Does |
|---|---|---|
| `ping` | — | Returns Device Owner state, location permission state, API level, inbox path |
| `provision` | `file` | Saves the enterprise profile described in the request file |
| `remove` | `ssid` | Deletes the enterprise profiles for that SSID |
| `status` | `ssid` (optional) | Phone info, saved enterprise networks, current connection |

### Transport

1. **Request file** (`provision` only). Secrets never go on a command line:
   ```bash
   adb push <local-temp>.json /sdcard/Android/data/com.enterprise.wifilite/files/inbox/<uuid>.json
   ```
2. **Command:**
   ```bash
   adb shell am broadcast -a com.enterprise.wifilite.CMD \
       -n com.enterprise.wifilite/.CommandReceiver -f 0x10000020 \
       --es op provision --es file <uuid>.json
   ```
   `-f 0x10000020` = deliver promptly, even to an app that has never been opened.
3. **Reply:** `am broadcast` waits for the agent and prints
   `Broadcast completed: result=0, data="<base64 JSON>"` (`result` is `0` on success, `1` on failure).
4. **Clean-up:** the agent deletes the request file on reading it; the script also runs
   `adb shell rm -f` on it and deletes its local temp copy.

### Request (built by the script; never written by hand)

```json
{
  "protocol": 1,
  "ssid": "netgear-eap1",
  "security": "WPA2-ENTERPRISE",
  "eap_method": "PEAP",
  "phase2_method": "MSCHAPV2",
  "identity": "testuser",
  "anonymous_identity": "anonymous",
  "password": "…",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n",
  "domain_suffix_match": "Candela - SERVER",
  "auto_connect": true,
  "connect_now": true
}
```

For TLS, `password` is replaced by `client_chain_pem`, `client_key_pkcs8_b64` and
`client_key_alg`. The `.p12` is opened on Linux and converted to certificate + PKCS#8
key, because some Android versions can't open `.p12` files written by OpenSSL 3.

### Reply

```json
{"protocol": 1, "op": "provision", "ok": true,
 "data": {"ssid": "netgear-eap1", "action": "added", "network_id": 3, "configuration_applied": true},
 "warnings": []}
```

On failure: `{"ok": false, "error": "<CODE>", "message": "<reason>"}`.

### Connection check

After provisioning, the script repeats until `connection_timeout_s`:
* `op=status`: is the phone on this SSID with supplicant state `COMPLETED`?
* `adb shell logcat -d -T <start> -e CTRL-EVENT-EAP`: looks for `CTRL-EVENT-EAP-FAILURE`
  (auth failure) or `CTRL-EVENT-EAP-TLS-CERT-ERROR` (server certificate rejected).

---

## 11. Android APIs used

**Agent app:** package `com.enterprise.wifilite`, version 1.1, minSdk 29, targetSdk 28,
no UI. Components: `CommandReceiver` (command entry, protected by
`android.permission.DUMP` so only the ADB shell can send commands), `Agent` (logic),
`AdminReceiver` (only for the optional Device Owner mode).

Permissions: `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `ACCESS_NETWORK_STATE`,
`ACCESS_FINE_LOCATION`, `ACCESS_BACKGROUND_LOCATION`.

| Class | Calls | Purpose |
|---|---|---|
| `WifiEnterpriseConfig` | `setEapMethod`, `setPhase2Method`, `setIdentity`, `setAnonymousIdentity`, `setPassword` | EAP method and credentials |
| | `setCaCertificates`, `setDomainSuffixMatch`, `setAltSubjectMatch` | Server certificate validation |
| | `setClientKeyEntryWithCertificateChain` | EAP-TLS client key + certificate |
| `WifiConfiguration` | `SSID`, `hiddenSSID`, `enterpriseConfig` | The network |
| | `setSecurityParams(SECURITY_TYPE_EAP / _EAP_WPA3_ENTERPRISE / _192_BIT)` | Security type (Android 11+ / WPA3 on 12+) |
| | `allowedKeyManagement = WPA_EAP + IEEE8021X` | WPA2-Enterprise on Android 10 |
| `WifiManager` | `getConfiguredNetworks` | Find existing profiles (no duplicates) |
| | `addNetwork`, `updateNetwork`, `removeNetwork` | Save / update / delete |
| | `enableNetwork`, `disableNetwork` | Auto-join and connect |
| | `getConnectionInfo`, `isWifiEnabled`, `isWpa3SuiteBSupported` | Status and capability checks |
| `ConnectivityManager` | `getNetworkCapabilities`, `getLinkProperties` | IP address and internet check |
| `CertificateFactory`, `KeyFactory`, `Signature` | | Parse certificates, check expiry, load the key, prove key matches certificate |
| `AppOpsManager` | `unsafeCheckOpNoThrow(OPSTR_FINE_LOCATION)` | Background location check (without it Android silently hides saved networks) |

**Saving logic:** no profile for the SSID → `addNetwork` (**added**). Same EAP method →
`updateNetwork` (**updated**, same network ID). Different EAP method → remove the old one,
then `addNetwork` (**replaced**), because an in-place update would keep the old method's
certificates attached.

---

## 12. Security

- Passwords and private keys travel only inside the pushed request file, never on a command line, and the file is deleted on both sides right after use.
- Only the ADB shell can send commands to the agent; other apps on the phone cannot.
- The agent never logs passwords or keys; reports contain none.
- Server certificate validation (CA + `domain_suffix_match`) can't be disabled.
- `certs/` and `reports/` are git-ignored. Don't commit profiles containing real passwords; keep `CHANGE_ME` in the repo, or use `password_env` / `password_file`.
- Anyone with ADB access to a phone can drive the agent: treat ADB access as admin access.

---

## 13. Limitations

- The agent can only change networks **it created**. Delete hand-made entries for the same SSID in the phone's Wi-Fi settings first.
- One profile per SSID: configuring a different method on the same SSID replaces the previous one.
- The no-Device-Owner mode relies on Android's legacy behaviour for targetSdk 28 apps. A future Android release could remove it; the optional Device Owner mode (`set-owner`) is the fallback.
- EAP methods other than PEAP, TTLS and TLS (TEAP, SIM, AKA) are not supported.
- Logcat-based failure detection depends on the phone's Wi-Fi logs; some OEM builds log less detail.

---

## 14. Troubleshooting

| Problem | Fix |
|---|---|
| `STATE unauthorized` | Unlock the phone and tap *Allow USB debugging* |
| `AGENT_NO_RESPONSE` | Run `install` again; on vivo/Xiaomi/OPPO enable *Install via USB* |
| `MISSING_PERMISSION` | Run `install` again; or `adb -s <SERIAL> shell pm grant com.enterprise.wifilite android.permission.ACCESS_FINE_LOCATION` (and `ACCESS_BACKGROUND_LOCATION`) |
| Error mentions `dpm set-device-owner` | The phone has the old 1.0 agent; run `install` again (check `adb -s <SERIAL> shell dumpsys package com.enterprise.wifilite \| grep versionName` shows 1.1) |
| `WIFI_API_REJECTED` | The SSID exists as a hand-made profile; delete it on the phone. Details: `adb -s <SERIAL> logcat -s WifiConfigManager` |
| `CERTIFICATE_EXPIRED` | Check dates: `openssl x509 -in certs/radius-ca.pem -noout -dates` |
| `AUTH_FAILED` | Check identity/password/`phase2_method`; watch RADIUS: `sudo tail -f /var/log/radius/radius.log` |
| `SERVER_CERT_REJECTED` | Wrong CA file or `domain_suffix_match`; re-read them as in section 6.1 |
| `NOT_CONNECTED` | Is the SSID in range and broadcasting? Does the AP use this RADIUS server (`/etc/raddb/clients.conf`)? |
| `UNSUPPORTED_SECURITY_TYPE` | WPA3 requested on Android 10/11 |

---

## 15. Rebuilding the APK

Only needed if you change `Agent.kt`. Requires JDK 17 and the Android SDK (platform 36).

```bash
cd agent
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew assembleDebug
cp build/outputs/apk/debug/ewifi-agent-debug.apk ewifi-agent.apk
```
