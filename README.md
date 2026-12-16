# Smart Lock Security Audit

A security assessment of a consumer smart-lock Android app (Smonet) and its control
protocol. The project combines **static analysis** of the shipped APK with **live
attacks** against a small test API that reproduces the app's insecure patterns, so
the attacks run against something I control rather than a real device.

## Static analysis of the APK (`apk_static_analysis/`)

Decompiled and inspected the app. Findings (`findings_output.txt`):

- **Transport security** — `cleartextTrafficPermitted = true` (plain HTTP allowed)
  and the app trusts user-installed certificates with no pinning, so its traffic is
  trivially intercepted with a proxy CA.
- **Hardcoded secrets** — signing/config strings shipped inside the APK's assets.
- **Cleartext endpoints** — device-cloud and LAN URLs hardcoded over `http://`.
- **Weak cryptographic primitives** referenced in the code: AES-ECB, DES, RC4 and
  PBEWithMD5 — all deprecated.
- **Over-privilege** — 36 permissions (fine location, camera, microphone, install
  packages), exported scan services, a low `minSdk`, and a bundled ad SDK.

## Live attacks against a test API (`lock_api_test.py`)

Rather than attack a real lock, I built a local server that reproduces the known
patterns (plaintext channel, a replayable unlock token with no nonce, and broken
object-level authorization), then ran the real attacks against it on `127.0.0.1`:

1. **Capture** the owner's legitimate unlock request.
2. **Replay** the exact request later — the lock opens again, because the token has
   no nonce or expiry.
3. **IDOR** — reuse the token but swap in a different lock's ID — opens a lock the
   attacker does not own, because the server never checks ownership.

## Fixes identified

TLS for all traffic, a per-request nonce or signed command to stop replay,
server-side ownership checks to stop IDOR, modern crypto in place of DES/RC4/MD5,
and removal of hardcoded secrets.

## Files

| Path | What |
|------|------|
| `apk_static_analysis/` | static-analysis script, findings, decoded network-security config |
| `lock_api_test.py` | test API reproducing the flaws + the replay and IDOR attack walkthrough |
| `screenshots/` | evidence |

*Academic security project. All attacks were run against a local test server I
built; no real device or third-party service was targeted.*
