#!/usr/bin/env python3
"""Enterprise Wi-Fi (PEAP / TTLS / TLS) provisioning for Android phones over ADB.

Single-file Linux controller for the Android agent in agent/ (com.enterprise.wifilite).

    python3 wifi_provision.py devices
    python3 wifi_provision.py install    [--serial S | --all]
    python3 wifi_provision.py set-owner  [--serial S | --all]      # optional, not required
    python3 wifi_provision.py configure  --config profiles/peap.json [--serial S | --all] [--no-verify]
    python3 wifi_provision.py status     [--serial S | --all] [--ssid SSID]
    python3 wifi_provision.py remove     --ssid SSID [--serial S | --all]
    python3 wifi_provision.py remove-owner [--serial S | --all] [--uninstall]

Also importable (e.g. from a LANforge script):
    from wifi_provision import configure_enterprise_wifi, remove_enterprise_wifi, get_enterprise_wifi_status

Requirements: Python 3.8+, adb, and `pip install cryptography` (only for configure).
Secrets never go on a command line: they travel in a file pushed to the agent and deleted after use.
"""

import argparse
import base64
import csv
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = "com.enterprise.wifilite"
ADMIN = f"{PKG}/.AdminReceiver"
RECEIVER = f"{PKG}/.CommandReceiver"
ACTION = f"{PKG}.CMD"
PROTOCOL = 1
ADB = os.environ.get("ADB", "adb")
DEFAULT_APK = HERE / "agent" / "ewifi-agent.apk"

SECURITY_TYPES = ("WPA2-ENTERPRISE", "WPA3-ENTERPRISE", "WPA3-ENTERPRISE-192")
PHASE2 = {"PEAP": ("MSCHAPV2", "GTC"), "TTLS": ("PAP", "MSCHAP", "MSCHAPV2", "GTC"), "TLS": ()}
TLS_FAIL = {"1": "UNTRUSTED (wrong CA)", "3": "NOT_YET_VALID", "4": "EXPIRED", "5": "SUBJECT_MISMATCH",
            "9": "DOMAIN_SUFFIX_MISMATCH", "10": "DOMAIN_MISMATCH"}


class Error(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# =============================================================================== ADB
def adb(serial, *args, timeout=60, check=True):
    cmd = [ADB] + (["-s", serial] if serial else []) + [str(a) for a in args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except FileNotFoundError:
        raise Error("ADB_NOT_FOUND", "adb not found: install platform-tools or set ADB=/path/to/adb")
    except subprocess.TimeoutExpired:
        raise Error("ADB_TIMEOUT", f"adb {args[0]} timed out after {timeout}s")
    out = p.stdout + p.stderr
    if serial and re.search(r"device '.*' not found|device offline|no devices/emulators found", out):
        raise Error("DEVICE_DISCONNECTED", f"{serial} is disconnected")
    if "unauthorized" in out and p.returncode != 0:
        raise Error("DEVICE_UNAUTHORIZED", f"{serial}: accept the 'Allow USB debugging' prompt on the phone")
    if check and p.returncode != 0:
        raise Error("ADB_ERROR", out.strip()[-300:])
    return out


def shell(serial, *args, **kw):
    return adb(serial, "shell", " ".join(shlex.quote(str(a)) for a in args), **kw)


def list_devices():
    """[(serial, state)] where state is device / unauthorized / offline / no_permissions."""
    devices = []
    for line in adb(None, "devices", timeout=15).splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], "no_permissions" if parts[1] == "no" else parts[1]))
    return devices


def device_info(serial):
    props = dict(re.findall(r"^\[(.+?)\]: \[(.*?)\]", shell(serial, "getprop"), re.M))
    api = int(props.get("ro.build.version.sdk") or 0)
    installed = f"package:{PKG}" in shell(serial, "pm", "list", "packages", PKG, check=False).split()
    owner = None
    if installed:
        try:
            owner = agent(serial, "ping", timeout=20)["data"]["device_owner"]
        except Error:
            pass
    return {"serial": serial, "manufacturer": props.get("ro.product.manufacturer"),
            "model": props.get("ro.product.model"), "android_version": props.get("ro.build.version.release"),
            "api_level": api, "supported": api >= 29, "agent_installed": installed, "device_owner": owner}


def agent(serial, op, timeout=60, **extras):
    """Sends a command to the agent and returns its JSON reply (raises Error on failure)."""
    cmd = ["am", "broadcast", "-a", ACTION, "-n", RECEIVER, "-f", "0x10000020", "--es", "op", op]
    for key, value in extras.items():
        if value is not None:
            cmd += ["--es", key, value]
    out = shell(serial, *cmd, timeout=timeout, check=False)
    m = re.search(r'Broadcast completed: result=-?\d+, data="([A-Za-z0-9+/=]+)"', out)
    if not m:
        raise Error("AGENT_NO_RESPONSE", "agent did not answer (installed? run: install)")
    reply = json.loads(base64.b64decode(m.group(1)))
    if not reply.get("ok"):
        raise Error(reply.get("error", "AGENT_ERROR"), reply.get("message", ""))
    return reply


# =============================================================================== profile + certificates
def load_profile(path):
    """Reads and validates a JSON profile. Relative file paths are relative to the profile file."""
    path = Path(path)
    try:
        cfg = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise Error("CONFIG_INVALID", f"cannot read {path}: {e}")
    errors = []

    def secret(name):  # value from "<name>", "<name>_env" or "<name>_file"
        if cfg.get(name + "_env"):
            value = os.environ.get(cfg[name + "_env"])
            if not value:
                errors.append(f"environment variable {cfg[name + '_env']} is not set")
            return value
        if cfg.get(name + "_file"):
            f = file_path(name + "_file")
            return f.read_text().strip() if f.is_file() else None
        return cfg.get(name)

    def file_path(key):
        p = Path(os.path.expanduser(cfg[key]))
        p = p if p.is_absolute() else path.parent / p
        if not p.is_file():
            errors.append(f"{key}: file not found: {p}")
        return p

    ssid = cfg.get("ssid", "")
    security = cfg.get("security", "WPA2-ENTERPRISE").upper()
    eap = cfg.get("eap_method", "").upper()
    phase2 = (cfg.get("phase2_method") or "").upper()
    if not 1 <= len(ssid.encode()) <= 32:
        errors.append("ssid must be 1-32 bytes")
    if security not in SECURITY_TYPES:
        errors.append(f"security must be one of {SECURITY_TYPES}")
    if eap not in PHASE2:
        errors.append("eap_method must be PEAP, TTLS or TLS")
    elif eap == "TLS" and phase2 not in ("", "NONE"):
        errors.append("TLS does not use phase2_method")
    elif eap != "TLS" and phase2 not in PHASE2[eap]:
        errors.append(f"{eap} phase2_method must be one of {PHASE2[eap]}")
    if not cfg.get("identity"):
        errors.append("identity is required")
    if not cfg.get("ca_certificate"):
        errors.append("ca_certificate is required (server certificate validation cannot be disabled)")
    if not cfg.get("domain_suffix_match"):
        errors.append("domain_suffix_match is required (the RADIUS server certificate's domain)")
    if security == "WPA3-ENTERPRISE-192" and eap != "TLS":
        errors.append("WPA3-ENTERPRISE-192 requires eap_method TLS")

    profile = {k: cfg.get(k) for k in ("ssid", "identity", "anonymous_identity", "domain_suffix_match",
                                       "alt_subject_match", "hidden_ssid")}
    profile.update(security=security, eap_method=eap, phase2_method=phase2 or None,
                   auto_connect=cfg.get("auto_connect", True), connect_now=cfg.get("connect_now", True),
                   verify=cfg.get("verify_connection", True), timeout=int(cfg.get("connection_timeout_s", 45)))
    if cfg.get("ca_certificate"):
        profile["ca_certificate"] = file_path("ca_certificate")
    if eap in ("PEAP", "TTLS"):
        profile["password"] = secret("password")
        if not profile["password"]:
            errors.append(f"{eap} requires password (or password_env / password_file)")
    if eap == "TLS":
        if not cfg.get("client_certificate"):
            errors.append("TLS requires client_certificate (.p12/.pfx, or PEM + client_private_key)")
        else:
            profile["client_certificate"] = file_path("client_certificate")
            profile["client_private_key"] = file_path("client_private_key") if cfg.get("client_private_key") else None
            profile["client_password"] = secret("client_certificate_password") or secret("client_private_key_password")
    if errors:
        raise Error("CONFIG_INVALID", "invalid profile " + str(path) + ":\n  - " + "\n  - ".join(errors))
    return profile


def build_request(profile):
    """Loads and checks certificates, returns (request dict for the agent, warnings)."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:
        raise Error("MISSING_DEPENDENCY", "run: pip install cryptography")
    warnings = []
    now = datetime.now(timezone.utc)

    def load_certs(data, label):
        blocks = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)
        try:
            certs = [x509.load_pem_x509_certificate(b) for b in blocks] or [x509.load_der_x509_certificate(data)]
        except ValueError:
            raise Error("CERTIFICATE_INVALID", f"{label} is not a valid PEM/DER certificate")
        for c in certs:
            not_after = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
            not_before = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=timezone.utc)
            who = f"{label} '{c.subject.rfc4514_string()}'"
            if now > not_after:
                raise Error("CERTIFICATE_EXPIRED", f"{who} expired on {not_after:%Y-%m-%d}")
            if now < not_before:
                raise Error("CERTIFICATE_NOT_YET_VALID", f"{who} is not valid before {not_before:%Y-%m-%d}")
            if (not_after - now).days < 30:
                warnings.append(f"{who} expires in {(not_after - now).days} days")
        return certs

    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def suite_b(cert):  # Android's WPA3-192 rule
        oid, key = cert.signature_algorithm_oid.dotted_string, cert.public_key()
        if oid == "1.2.840.113549.1.1.12" and isinstance(key, rsa.RSAPublicKey) and key.key_size >= 3072:
            return "RSA"
        if oid == "1.2.840.10045.4.3.3" and isinstance(key, ec.EllipticCurvePublicKey) and key.curve.key_size >= 384:
            return "EC"
        return None

    cas = load_certs(profile["ca_certificate"].read_bytes(), "CA certificate")
    req = {"protocol": PROTOCOL, **{k: profile[k] for k in (
        "ssid", "security", "eap_method", "phase2_method", "identity", "anonymous_identity",
        "domain_suffix_match", "alt_subject_match", "auto_connect", "connect_now", "hidden_ssid")}}
    req["ca_pem"] = "".join(pem(c) for c in cas)
    req = {k: v for k, v in req.items() if v is not None}
    if profile["eap_method"] in ("PEAP", "TTLS"):
        req["password"] = profile["password"]
    client = None
    if profile["eap_method"] == "TLS":
        cert_file, key_file, password = profile["client_certificate"], profile["client_private_key"], profile["client_password"]
        pw = password.encode() if password else None
        if cert_file.suffix.lower() in (".p12", ".pfx"):
            try:
                key, client, extra = pkcs12.load_key_and_certificates(cert_file.read_bytes(), pw)
            except ValueError:
                raise Error("CERTIFICATE_INVALID", f"cannot open {cert_file.name}: wrong password or corrupt file")
            extra = list(extra or [])
        else:
            chain = load_certs(cert_file.read_bytes(), "Client certificate")
            try:
                key = serialization.load_pem_private_key((key_file or cert_file).read_bytes(), pw)
            except (ValueError, TypeError):
                raise Error("PRIVATE_KEY_INVALID", "cannot load client private key (missing/wrong password?)")
            client, extra = chain[0], chain[1:]
        if key is None or client is None:
            raise Error("CERTIFICATE_INVALID", "client credential must contain a private key and certificate")
        load_certs(pem(client).encode(), "Client certificate")
        spki = serialization.PublicFormat.SubjectPublicKeyInfo
        if key.public_key().public_bytes(serialization.Encoding.DER, spki) != \
                client.public_key().public_bytes(serialization.Encoding.DER, spki):
            raise Error("KEY_CERT_MISMATCH", "client private key does not match the client certificate")
        # Chain for Android: leaf, then intermediates (self-signed roots left out).
        intermediates = [c for c in extra if c.subject != c.issuer]
        req["client_chain_pem"] = pem(client) + "".join(pem(c) for c in intermediates)
        req["client_key_pkcs8_b64"] = base64.b64encode(key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())).decode()
        req["client_key_alg"] = "EC" if isinstance(key, ec.EllipticCurvePrivateKey) else "RSA"
    if profile["security"] == "WPA3-ENTERPRISE-192":
        types = {suite_b(c) for c in cas + ([client] if client else [])}
        if None in types or len(types) != 1:
            raise Error("CERTIFICATE_INVALID", "WPA3-192 needs all certificates ECDSA P-384/SHA-384 "
                                               "or all RSA-3072/SHA-384 (same type for CA and client)")
    req["_ca_sha256"] = [c.fingerprint(hashes.SHA256()).hex(":") for c in cas]  # for the report only
    return req, warnings


# =============================================================================== per-device operations
def _push_and_provision(serial, request, inbox):
    """Writes the request to a private temp file, pushes it to the agent inbox, runs it, cleans up."""
    name = f"{uuid.uuid4().hex}.json"
    remote = f"{inbox}/{name}"
    fd, local = tempfile.mkstemp(suffix=".json")  # created with mode 0600
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({k: v for k, v in request.items() if not k.startswith("_")}, f)
        adb(serial, "push", local, remote, timeout=60)
    finally:
        os.remove(local)
    try:
        return agent(serial, "provision", file=name)
    finally:
        shell(serial, "rm", "-f", remote, check=False)  # agent deletes it too


def verify_connection(serial, ssid, since, timeout):
    """Polls until the phone is authenticated on `ssid`, or EAP failure evidence appears in logcat."""
    deadline = time.time() + timeout
    while True:
        st = agent(serial, "status", timeout=30, ssid=ssid)["data"]
        if st.get("target_connected"):
            extra = "" if st.get("has_ip") else "; no IP address yet"
            return "CONNECTED", "authenticated and associated (supplicant COMPLETED)" + extra
        if not st.get("wifi_enabled"):
            return "WIFI_DISABLED", "Wi-Fi is off on the phone (adb shell svc wifi enable)"
        events = shell(serial, "logcat", "-d", "-T", since, "-e", "CTRL-EVENT-EAP", check=False, timeout=30)
        m = re.search(r"CTRL-EVENT-EAP-TLS-CERT-ERROR\s+reason=(\d+)(?:.*?err='([^']*)')?", events)
        if m:
            return "SERVER_CERT_REJECTED", f"phone rejected the RADIUS certificate: {TLS_FAIL.get(m.group(1), m.group(1))}"
        if "CTRL-EVENT-EAP-FAILURE" in events:
            return "AUTH_FAILED", "EAP authentication failed (wrong credentials / client cert / RADIUS reject)"
        if time.time() > deadline:
            return "NOT_CONNECTED", f"not connected after {timeout}s (state {st.get('supplicant_state')}; SSID in range?)"
        time.sleep(2)


def configure_device(serial, request, profile, verify=True, retries=2):
    rec = {"serial": serial, "operation": "configure", "ssid": profile["ssid"], "security": profile["security"],
           "eap_method": profile["eap_method"], "phase2_method": profile["phase2_method"],
           "provisioning_status": "FAILED", "connection_status": "NOT_VERIFIED",
           "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    start = time.time()
    try:
        info = device_info(serial)
        rec.update({k: info[k] for k in ("manufacturer", "model", "android_version", "api_level")})
        if not info["supported"]:
            raise Error("DEVICE_NOT_SUPPORTED", f"API {info['api_level']} < 29 (Android 10 is the minimum)")
        if not info["agent_installed"]:
            raise Error("AGENT_NOT_INSTALLED", "run: install")
        ping = agent(serial, "ping")["data"]  # Device Owner is optional (agent targets API 28)
        since = shell(serial, "date", "+%s").strip() + ".000"
        for attempt in range(retries + 1):
            try:
                reply = _push_and_provision(serial, request, ping["inbox"])
                break
            except Error as e:
                if e.code not in ("AGENT_NO_RESPONSE", "ADB_TIMEOUT") or attempt == retries:
                    raise
                time.sleep(3)
        rec.update(provisioning_status="APPLIED", action=reply["data"]["action"],
                   network_id=reply["data"]["network_id"], warnings=" | ".join(reply.get("warnings", [])))
        if verify and profile["verify"] and profile["connect_now"] and profile["auto_connect"]:
            rec["connection_status"], rec["connection_detail"] = verify_connection(
                serial, profile["ssid"], since, profile["timeout"])
    except Error as e:
        rec.update(error_code=e.code, error_message=str(e))
        if rec["provisioning_status"] == "APPLIED" and e.code == "DEVICE_DISCONNECTED":
            rec["connection_status"] = "DEVICE_DISCONNECTED"
    rec["duration_s"] = round(time.time() - start, 1)
    return rec


def remove_device(serial, ssid):
    rec = {"serial": serial, "operation": "remove", "ssid": ssid, "provisioning_status": "FAILED",
           "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        data = agent(serial, "remove", ssid=ssid)["data"]
        rec.update(provisioning_status="REMOVED" if data["action"] == "removed" else "NOT_PRESENT",
                   action=data["action"])
    except Error as e:
        rec.update(error_code=e.code, error_message=str(e))
    return rec


def install(serial, apk):
    out = adb(serial, "install", "-r", "-t", apk, timeout=240, check=False)
    if "Success" not in out:
        raise Error("INSTALL_FAILED", out.strip()[-300:])
    for perm in ("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"):
        shell(serial, "pm", "grant", PKG, f"android.permission.{perm}", check=False)
    return "installed"


def set_owner(serial):
    accounts = sum(int(n) for n in re.findall(r"Accounts: (\d+)", shell(serial, "dumpsys", "account", check=False)))
    if accounts:
        raise Error("ACCOUNTS_PRESENT", f"{accounts} account(s) on the phone: remove them or factory reset first")
    for attempt in (1, 2):
        out = shell(serial, "dpm", "set-device-owner", ADMIN, check=False, timeout=60)
        if "Success" in out:
            return "device owner set"
        if "already" in out.lower():
            if agent(serial, "ping")["data"]["device_owner"]:
                return "already device owner"
            raise Error("OTHER_DEVICE_OWNER", "another app is Device Owner: factory reset the phone")
        time.sleep(3)
    reason = next((l for l in out.splitlines() if "Exception" in l or l.startswith("Error")), out.strip()[:200])
    raise Error("SET_OWNER_FAILED", reason)


def remove_owner(serial, uninstall=False):
    out = shell(serial, "dpm", "remove-active-admin", ADMIN, check=False)
    if "Success" not in out:
        raise Error("REMOVE_OWNER_FAILED", out.strip()[:200])
    if uninstall:
        adb(serial, "uninstall", PKG, check=False)
    return "device owner released" + (", agent uninstalled" if uninstall else "")


# =============================================================================== reports
COLUMNS = ["serial", "manufacturer", "model", "android_version", "api_level", "operation", "ssid", "security",
           "eap_method", "phase2_method", "provisioning_status", "action", "network_id", "connection_status",
           "connection_detail", "error_code", "error_message", "warnings", "timestamp", "duration_s"]


def write_reports(records, report_dir, name):
    Path(report_dir).mkdir(parents=True, exist_ok=True)
    base = Path(report_dir) / f"{name}-{datetime.now():%Y%m%d-%H%M%S}"
    base.with_suffix(".json").write_text(json.dumps(records, indent=2))
    with base.with_suffix(".csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(records)
    return base


def print_table(records, cols):
    def cell(r, c):
        v = r.get(c)
        return "-" if v is None else ("yes" if v is True else "no" if v is False else str(v))
    widths = {c: max([len(c)] + [len(cell(r, c)) for r in records]) for c in cols}
    print("  ".join(c.upper().ljust(widths[c]) for c in cols))
    for r in records:
        print("  ".join(cell(r, c).ljust(widths[c]) for c in cols))
    for r in records:
        for key in ("error_message", "connection_detail", "warnings"):
            if r.get(key):
                print(f"  [{r['serial']}] {key}: {r[key]}")


# =============================================================================== Python API
def configure_enterprise_wifi(serial, profile_path, verify=True):
    """Provision one phone. Returns a dict with provisioning_status and connection_status."""
    profile = load_profile(profile_path)
    request, warnings = build_request(profile)
    rec = configure_device(serial, request, profile, verify)
    rec["ca_sha256"] = request["_ca_sha256"]
    return rec


def remove_enterprise_wifi(serial, ssid):
    return remove_device(serial, ssid)


def get_enterprise_wifi_status(serial, ssid=None):
    return agent(serial, "status", ssid=ssid)["data"]


# =============================================================================== CLI
def pick_serials(args):
    devices = list_devices()
    if not devices:
        raise Error("NO_DEVICES", "no phones found by adb (cable, USB debugging, `adb devices`)")
    ready = [s for s, state in devices if state == "device"]
    for s, state in devices:
        if state != "device":
            log(f"[{s}] skipped: {state}")
    if args.serial:
        return args.serial
    if args.all:
        return ready
    if len(devices) == 1 and ready:
        return ready
    raise Error("SELECT_DEVICE", f"{len(devices)} phones connected: use --serial SERIAL or --all")


def run_parallel(serials, fn):
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(serials)))) as pool:
        return list(pool.map(fn, serials))


def simple_action(serials, fn):
    """Runs fn(serial) on each phone and prints one line per phone. Returns exit code."""
    def safe(s):
        try:
            return s, fn(s), None
        except Error as e:
            return s, None, e
    failed = 0
    for s, result, err in run_parallel(serials, safe):
        if err:
            failed += 1
            print(f"[{s}] FAILED {err.code}: {err}")
        else:
            print(f"[{s}] {result}")
    return 1 if failed else 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Enterprise Wi-Fi provisioning for Android over ADB")
    sub = p.add_subparsers(dest="cmd", required=True)
    target = argparse.ArgumentParser(add_help=False)
    target.add_argument("--serial", action="append", help="phone serial (repeatable)")
    target.add_argument("--all", action="store_true", help="all connected phones")
    sub.add_parser("devices", help="list phones")
    sub.add_parser("install", parents=[target], help="install/update the agent APK").add_argument(
        "--apk", default=str(DEFAULT_APK))
    sub.add_parser("set-owner", parents=[target], help="optional: make the agent Device Owner")
    sub.add_parser("remove-owner", parents=[target], help="release Device Owner").add_argument(
        "--uninstall", action="store_true")
    c = sub.add_parser("configure", parents=[target], help="provision an enterprise profile")
    c.add_argument("--config", required=True)
    c.add_argument("--no-verify", action="store_true", help="do not wait for authentication")
    c.add_argument("--report-dir", default="reports")
    s = sub.add_parser("status", parents=[target], help="agent and connection status")
    s.add_argument("--ssid")
    r = sub.add_parser("remove", parents=[target], help="remove the profile for an SSID")
    r.add_argument("--ssid", required=True)
    r.add_argument("--report-dir", default="reports")
    args = p.parse_args(argv)

    try:
        if args.cmd == "devices":
            infos = []
            for serial, state in list_devices():
                info = device_info(serial) if state == "device" else {"serial": serial}
                infos.append({**info, "state": state})
            if not infos:
                print("no phones found by adb")
                return 3
            print_table(infos, ["serial", "state", "manufacturer", "model", "android_version", "api_level",
                                "supported", "agent_installed", "device_owner"])
            return 0
        if args.cmd == "configure":
            profile = load_profile(args.config)  # validate everything before touching phones
            request, warnings = build_request(profile)
            for w in warnings:
                log(f"warning: {w}")
            serials = pick_serials(args)
            log(f"configuring '{profile['ssid']}' ({profile['security']}, EAP-{profile['eap_method']}) "
                f"on {len(serials)} phone(s)")
            records = run_parallel(serials, lambda sr: configure_device(sr, request, profile, not args.no_verify))
            print_table(records, ["serial", "model", "api_level", "eap_method", "provisioning_status", "action",
                                  "connection_status", "error_code", "duration_s"])
            print(f"report: {write_reports(records, args.report_dir, 'configure')}.json/.csv")
            ok = all(r["provisioning_status"] == "APPLIED" and r["connection_status"] in ("CONNECTED", "NOT_VERIFIED")
                     for r in records)
            return 0 if ok else 1
        serials = pick_serials(args)
        if args.cmd == "remove":
            records = run_parallel(serials, lambda sr: remove_device(sr, args.ssid))
            print_table(records, ["serial", "ssid", "provisioning_status", "error_code"])
            write_reports(records, args.report_dir, "remove")
            return 0 if all(r["provisioning_status"] != "FAILED" for r in records) else 1
        if args.cmd == "status":
            return simple_action(serials, lambda sr: json.dumps(get_enterprise_wifi_status(sr, args.ssid), indent=2))
        if args.cmd == "install":
            if not Path(args.apk).is_file():
                raise Error("APK_NOT_FOUND", f"{args.apk} not found")
            return simple_action(serials, lambda sr: install(sr, args.apk))
        if args.cmd == "set-owner":
            return simple_action(serials, set_owner)
        if args.cmd == "remove-owner":
            return simple_action(serials, lambda sr: remove_owner(sr, args.uninstall))
    except Error as e:
        log(f"ERROR {e.code}: {e}")
        return 2 if e.code.startswith(("CONFIG", "CERTIFICATE", "PRIVATE_KEY", "KEY_CERT")) else 3


if __name__ == "__main__":
    sys.exit(main())
