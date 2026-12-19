# WICK Settings Gateway 2.0

**Part of the Rich Gang AI asset sale — $10,000 cash flat, no earnout.**
Listing: https://vertosmarket.com/project/cmwih45il009hd8cfmwv9t9tl
Contact: 33richchosen@gmail.com
No LICENSE file: viewing this code grants no usage rights. The sale is the IP/copyright, characters/world/brand, and repo transfer.

One governed doorway between AI agents (JEET WICK, WICK, the Council minds, CODER, ANALYST, any spawned sub-agent) and an Android phone's settings.

## What it does

- **Capability tokens (macaroons):** every agent holds an HMAC-chained token. Any holder can narrow it for a sub-agent offline; nobody can widen it. Expiry, read-only, target patterns, action lists, and a hard delegation-depth cap are enforced cryptographically.
- **Per-agent profiles** with schema-validated settings (type, range, enum).
- **MASTER STOP:** one file freezes every call. Only a human can resume.
- **Rate limiting:** a token bucket per root agent, shared by all descendants, so a swarm cannot multiply its budget by spawning children.
- **Flap detection:** rapid back-and-forth changes quarantine the agent.
- **Lockout guard:** refuses changes that would sever the link (Wi-Fi off over wireless ADB; Wi-Fi and mobile data both off).
- **Human-in-the-loop approvals,** executed on approval, from CLI or HTTP API.
- **Confirm-or-revert:** risky changes auto-revert unless the agent confirms it is still alive and in control.
- **Undo journal** for every change, with before/after values.
- **Tamper-evident audit log:** HMAC hash chain in SQLite; `verify` detects edits.
- **HTTP API** (stdlib, localhost by default, bearer tokens) for web front ends.
- Simulated device backend for development and tests.

## Quick start

```bash
python wick_settings.py status --agent WICK
python wick_settings.py put system screen_brightness 120 --agent WICK
python wick_settings.py mint JEET --ttl 3600
python wick_settings.py serve --port 8787
python wick_settings.py stop "testing"
python wick_settings.py resume
python wick_settings.py audit --tail 20
python wick_settings.py verify
```

## Tests

```bash
python -m unittest test_wick_settings -v   # 25 tests, simulated phone
```

## Honest status

Pre-revenue. Verified against the simulated phone backend (25/25 tests). Real-device control runs over ADB from a machine you control and has not been device-verified by the author on production hardware. No warranty.

Founder: Richard Lambeth, Founder & CEO, Rich Gang AI Productions, Huffman, Texas.
"I wasn't meant to build a chatbot — I was meant to build thrones."
