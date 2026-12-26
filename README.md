# SpriteGate (`Invaria-Sprite`) — Fly.io Hack-mas 2026 Triple-Threat Entry

- **Live Deployed Fly.io Sprite (1998 Ugly Holiday Sweater UI):** https://spritegate-hackmas-b7tco.sprites.app/?theme=sweater
- **Live Deployed Fly.io Sprite (Enterprise Mission-Control UI):** https://spritegate-hackmas-b7tco.sprites.app/
- **Live Zero-Token Sprites Connector Probe Endpoint:** https://spritegate-hackmas-b7tco.sprites.app/api/live-connector-probe
- **Hack-mas Deadline:** Friday, January 1, 2027 (before midnight PST) at https://fly.io/hackmas

## Simultaneous Prize Targets (`$5,000` Combined Eligible Tracks)

1. **Grand Prize (`$2,500`):** Hardware-isolated **Fly.io Sprite** microVM (`Linux spritegate-hackmas 6.12.123-fly x86_64`) running untrusted scientific/engineering PR code safely with **zero credentials inside the VM** (`https://api.sprites.dev/v1/gateway/...` & `http://sprite.internal/v1/gateway/...`, zero `Authorization` headers, live `/proc/self/environ` attestation, and live connected **GitHub OAuth** + **Fly.io Machines** Sprites Connectors).
2. **Box Partner Prize (`$1,500`):** Pulls authoritative engineering compliance tolerances (`BOX-ENG-SPEC-2027-REV4`) via **Box Sprites Connector** protocol, verifies candidate PRs against physical conservation + IEEE-754 precision + exact two-sided sign-test gates, and archives a signed **OASIS SARIF 2.1.0 Compliance Certificate** back to **Box**!
3. **Ugliest Sweater Award (`$1,000`):** 1-click live toggle (`/?theme=sweater`) transforms the enterprise mission-control UI into ***"SANTA'S BRUTALLY HONEST 1998 KNITTED CYBER-SWEATER CODE AUDITOR"*** — CSS cross-stitch argyle sweater pattern, blinking Christmas lights, `<marquee>` elf ticker, synthesized 8-bit WebAudio jingle vs coal buzzer, and Nice List / Double-Coal verdicts!

## Live Production Screenshots (Running on Fly.io Sprite `spritegate-hackmas`)

### 1998 Knitted Ugly Holiday Sweater Mode (`/?theme=sweater`)
![SpriteGate 1998 Ugly Holiday Sweater Mode](artifacts/spritegate_ugly_sweater_live.png)

### Enterprise Mission-Control Mode (`/`)
![SpriteGate Enterprise Mission-Control Mode](artifacts/spritegate_enterprise_live.png)

## Verified Zero-Token Sprites Connector Execution Proof

Live `GET https://spritegate-hackmas-b7tco.sprites.app/api/live-connector-probe` executed inside `Linux spritegate-hackmas 6.12.123-fly x86_64` with `Authorization: NONE` and zero tokens in `/proc/self/environ`:

```json
{
  "ok": true,
  "provider": "github",
  "display_name": "zuhalsicim",
  "upstream_host": "api.github.com",
  "gateway_url_called": "https://api.sprites.dev/v1/gateway/github/ZpZusx-6uPl8EqVTIQDa0w/user",
  "authorization_header_sent": false,
  "http_status": 200,
  "sprites_request_id": "GPTMv6j-6Z8eOlz_XTcE",
  "sprite_kernel": "Linux spritegate-hackmas 6.12.123-fly x86_64",
  "response_preview": {
    "login": "zuhalsicim",
    "name": "Zuhal Karadavut",
    "html_url": "https://github.com/zuhalsicim",
    "all_active_sprite_connectors": [
      "custom_api (Fly.io Machines)",
      "github (zuhalsicim)"
    ]
  }
}
```

## Instant Local Preview & Verification (Zero Dependencies — Pure Python 3.12 Stdlib!)

```powershell
# 1. Run full end-to-end integration test suite (5 tests covering Box+GitHub Connectors, FP16 drift, and Grinch token-exfiltration defense)
python -m unittest -v test_spritegate.py

# 2. Launch interactive Dual-Mode Web UI locally with built-in Sprites Gateway simulator:
python server.py --mock-gateway --port 8080
# -> Enterprise UI:      http://127.0.0.1:8080/
# -> 1998 Ugly Sweater:  http://127.0.0.1:8080/?theme=sweater
```

## Real Fly.io Sprite Deployment (`sprite-env` Auto-Waking HTTP Service)

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy_to_sprite.ps1 -SpriteName spritegate-hackmas
```

## Ready-to-Paste Hack-mas Submission & `@flydotio` Social Share

**Social Post (X / Bluesky / LinkedIn — required by Hack-mas Step 2):**
> Built **SpriteGate** for @flydotio #Hackmas! 🧶🎄
> It runs untrusted PR kernels inside a hardware-isolated Fly.io Sprite with **0 secrets in `/proc/self/environ`**—calling GitHub & Box strictly through **Sprites Connectors** (`Authorization: NONE`), catching silent FP16 physics bugs behind green CI, and flipping in 1 click into a 1998 Knitted Holiday Sweater Auditor with 8-bit audio!
> Live Sprite: https://spritegate-hackmas-b7tco.sprites.app/?theme=sweater
> Code: https://github.com/zuhalsicim/spritegate-fly-hackmas

**2-Sentence Official Submission Description:**
> **SpriteGate** is a zero-trust scientific & compliance PR verifier running inside a hardware-isolated Fly.io Sprite (`spritegate-hackmas`) that brokers outbound GitHub, Fly Machines, and Box compliance calls strictly through **Fly.io Sprites Connectors** with zero OAuth/API secrets inside the microVM—even when auditing adversarial prompt-injected code. It catches silent IEEE-754 underflow and conservation-drift bugs that survive green RMSE CI, emits signed OASIS SARIF 2.1.0 compliance certificates, and transforms in one click into **Santa's 1998 Knitted Cyber-Sweater Code Auditor** complete with blinking lights and 8-bit WebAudio verdicts.
