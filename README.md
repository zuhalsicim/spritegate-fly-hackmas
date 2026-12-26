# SpriteGate (`Invaria-Sprite`) — Fly.io Hack-mas 2026 Triple-Threat Entry

**Deadline:** Friday, January 1, 2027 (before midnight PST) at `https://fly.io/hackmas`
**Simultaneous Prize Targets (`$5,000` Combined Eligible Tracks):**
1. **Grand Prize (`$2,500`):** Hardware-isolated **Fly.io Sprites 2** agent running untrusted scientific/engineering PR code safely with **zero credentials inside the VM** (`http://sprite.internal/v1/gateway/...`, zero `Authorization` headers, live `/proc/self/environ` attestation).
2. **Box Partner Prize (`$1,500`):** Pulls authoritative engineering compliance tolerances (`BOX-ENG-SPEC-2027-REV4`) from **Box** via the **Box Sprites Connector**, verifies candidate PRs against physical conservation + IEEE-754 precision + exact two-sided sign-test gates, and archives a signed **OASIS SARIF 2.1.0 Compliance Certificate** back to **Box**!
3. **Ugliest Sweater Award (`$1,000`):** 1-click live toggle (`/?theme=sweater`) transforms the enterprise mission-control UI into ***"SANTA'S BRUTALLY HONEST 1998 KNITTED CYBER-SWEATER CODE AUDITOR"*** — CSS cross-stitch argyle sweater pattern, blinking Christmas lights, `<marquee>` elf ticker, synthesized 8-bit WebAudio jingle vs coal buzzer, and Nice List / Double-Coal verdicts!

## Instant Local Preview & Verification (Zero Dependencies — Pure Python 3.12 Stdlib!)

```powershell
# 1. Run full end-to-end integration test suite (5 tests covering Box+GitHub Connectors, FP16 drift, and Grinch token-exfiltration defense)
python -m unittest -v test_spritegate.py

# 2. Launch interactive Dual-Mode Web UI locally with built-in Sprites 2 Gateway simulator:
python server.py --mock-gateway --port 8080
# -> Enterprise UI:      http://127.0.0.1:8080/
# -> 1998 Ugly Sweater:  http://127.0.0.1:8080/?theme=sweater
```

## 1-Command Real Fly.io Sprite Deployment

```powershell
# Log into Fly.io Free plan, connect Box & GitHub in Fly Dashboard -> Connectors, then run:
.\deploy_to_sprite.ps1 -SpriteName spritegate-hackmas
```

## Ready-to-Paste 2-Sentence Hack-mas Submission Blurp
> **SpriteGate** is a zero-trust scientific & compliance PR verifier living inside a hardware-isolated Fly.io Sprite that pulls engineering tolerance specs from **Box** and untrusted pull-request kernels from **GitHub** strictly via **Sprites 2 Connectors** (`http://sprite.internal/v1/gateway/...`), keeping zero OAuth/API secrets inside the microVM even when executing adversarial prompt-injected code. It catches silent IEEE-754/conservation bugs that survive green RMSE CI, archives signed OASIS SARIF 2.1.0 certificates back to Box, and flips in one click into a gloriously tacky **1998 Knitted Holiday Sweater Auditor** with 8-bit audio verdicts!
