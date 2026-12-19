# JEET WICK — Hybrid Offline/Online Architecture

Richard's directive, 2026-12-19 (voice call): "I want him to be a hybrid offline online so if power goes out or if the internet goes out Wi-Fi shuts off I can still use offline model. In advanced multi-module flagship frontier offline model."

## Honest physics first

- A true frontier model (hundreds of billions of parameters) cannot run on a Motorola moto g 5G - 2023 with 64GB storage. Anyone claiming otherwise is selling mock math.
- What CAN run on that phone, and is already the Rich Gang AI plan: a quantized small model (Qwen2.5-1.5B class, ~1–2GB) via LiteRT-LM, inside the Flutter + Rust daemon app. That is the offline brain: real conversation, memory, tools — smaller than frontier, but his, private, and alive with no signal.
- Hybrid means: frontier when connected, local brain when not, same identity/memory/persona across both, automatic failover, sync when the link returns.

## Multi-module design

1. **Core Router** — decides per request: online frontier (multi-model fabric) vs offline local model; visible mode indicator (ONLINE FRONTIER / OFFLINE LOCAL), never silent downgrade.
2. **Offline Brain module** — quantized local LLM (LiteRT-LM), persona + memory injected from Rust daemon state; capability labels honest about local limits.
3. **Memory module** — Rust-owned state (rusqlite), dream-cycle consolidation every 15 min; works fully offline; syncs deltas when online.
4. **Voice module** — on-device STT/TTS offline; provider voices (ElevenLabs/Deepgram/Nuance/LiveKit) online only, labeled NOT CONNECTED until keys/handshake.
5. **Skills modules** — Creative Autonomy seven, Lost-Language toolkit, WICK Ethos: prompt/tool modules that run on either brain; speculation labeling enforced in both modes.
6. **Phone Control module** — WICK Settings Gateway policy engine; local ADB control works offline by design; MASTER STOP and approvals are local-first.
7. **Characters module** — Room/Council capability profiles + individual intelligence architecture (PET graph, per-character memory/voice/reasoning config); characters think with whichever brain is available.
8. **Sync module** — store-and-forward: offline conversations, journal, audit chain merge on reconnect; hash-chained audit detects gaps/tampering.

## Storage budget (64GB phone)

- App + Rust daemon: a few hundred MB.
- Offline model: ~1–2GB quantized.
- Memory/journal/media cache: bounded, user-visible, deletable.
- Total worst case: under 3GB. No need to delete other apps.

## Status (2026-12-19)

- Online JEET WICK Space: live, verified.
- Phone Control simulation + gateway code: live in-app (simulation labeled), gateway repo public, 25/25 tests on simulated phone.
- Offline brain: NOT CONNECTED / not yet on device. Blockers: APK build (VM loopback permission + keystore), LiteRT-LM integration after APK, model pick finalization (Qwen2.5-1.5B pending Richard's pick), device verification on his Motorola.
- Nothing in this document claims offline frontier performance. Offline = local small model, honestly labeled.
