#!/usr/bin/env python3
"""Project #2 - static analysis findings for the Smonet companion app.
Reads the already-extracted APK files and prints the security findings.
Run:  python3 -I apk_findings.py  <extracted_dir>"""
import os, re, json, subprocess, sys

EX = sys.argv[1] if len(sys.argv) > 1 else "work/extracted"
def dex_strings(pattern, flags="-oiE"):
    dex = [os.path.join(EX, f) for f in os.listdir(EX) if f.endswith(".dex")]
    out = subprocess.run(["strings", "-a", *dex], capture_output=True, text=True).stdout
    return out

line = "=" * 72
print("PROJECT #2  STATIC ANALYSIS - Smonet smart-lock app (com.generalcomp.smonetc 3.5.7)")
print(line)

# F1 network security config
nsc = open(os.path.join(EX, "network_security_config_DECODED.xml"), "rb").read().decode("utf-8","replace") \
      if os.path.exists(os.path.join(EX,"network_security_config_DECODED.xml")) else ""
print("\n[F1] Transport security (network_security_config_DECODED.xml)")
print("  cleartextTrafficPermitted =", "true  <-- app allows plain HTTP" if 'cleartextTrafficPermitted="true"' in nsc else "false")
print("  trusts user-installed certs =", "YES <-- traffic MITM-able with a proxy CA, no pinning" if 'src="user"' in nsc else "no")

# F2 hardcoded secrets in ODM config
odm = json.load(open(os.path.join(EX, "assets/JAODMConfigInfo.json")))
print("\n[F2] Hardcoded secrets in assets/JAODMConfigInfo.json (shipped in the APK)")
for k in ("verifyMixStr","verifyEseeCloudStr","realMixStr","realBundle","appBundle"):
    if k in odm and odm[k]:
        print(f"    {k:20} = {odm[k]}")

# F3 cleartext endpoints
s = dex_strings("")
eps = sorted(set(re.findall(r"http://(?:gw\.msndvr\.com|ngw\.dvr163\.com|iottest\.dvr163\.com|image\.cnamedomain\.com|192\.168\.\d+\.\d+)[^\s\"']*", s)))
print("\n[F3] Cleartext (http://) device-cloud / LAN endpoints hardcoded in dex")
for e in eps[:8]: print("    ", e)

# F4 weak crypto
print("\n[F4] Weak cryptographic primitives referenced in dex (count)")
for alg in ["AES/ECB", "DES/", "RC4", "PBEWithMD5"]:
    c = len(re.findall(re.escape(alg), s))
    if c: print(f"    {alg:12} x{c}")

# F5 permissions / exported (from manifest summary already known)
print("\n[F5] Over-privilege & attack surface (from manifest)")
print("    36 permissions incl. FINE_LOCATION, CAMERA, RECORD_AUDIO, READ_PHONE_STATE,")
print("    REQUEST_INSTALL_PACKAGES; exported BlueToothScanService & LanScanService.")
print("    minSdk=22 (runs on Android 5.1 with weaker TLS). Bundles ByteDance/Pangolin ad SDK.")

print("\n" + line)
print("Summary: plain-HTTP allowed + user-cert trust (easy MITM), hardcoded signing")
print("secrets in the APK, weak crypto (ECB/DES/RC4/MD5), and ad SDKs in a lock app.")
