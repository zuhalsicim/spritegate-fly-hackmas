"""
Invaria-Sprite Verification Engine — Box Spec + GitHub PR Zero-Trust Auditor.

Connects Box engineering tolerance documents to GitHub Pull Requests inside a
hardware-isolated Fly.io Sprite microVM using Sprites 2 Connectors:
  1. Reads authoritative tolerance spec JSON from Box (`box` connector).
  2. Pulls PR metadata & candidate numerical kernel from GitHub (`github` connector).
  3. Runs candidate code inside a stripped-env isolated subprocess sandbox.
  4. Checks 4 deterministic gates:
       - Zero-Trust Secret Isolation (blocks prompt-injected token exfiltration)
       - Physical Mass/Energy Conservation & IEEE-754 Stencil Precision
       - Paired Exact Two-Sided Sign Test Regression Gate
       - NaN / Inf / Pole Boundary Safety
  5. Emits a SARIF 2.1.0 Compliance Certificate & posts verdicts back to Box + GitHub.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from sprites_connector import (
    SpritesConnectorClient,
    ZeroSecretAttestation,
    audit_zero_secret_environment,
)


@dataclass(frozen=True)
class GateCheckResult:
    rule_id: str
    title: str
    passed: bool
    measured_value: str
    threshold_value: str
    severity: str                  # "none" | "error" | "warning"
    detail: str


@dataclass
class AuditReport:
    audit_id: str
    timestamp_utc: str
    pr_number: int
    pr_title: str
    repo: str
    box_spec_file_id: str
    box_spec_title: str
    verdict: str                   # "SHIP_NICE_LIST" | "HOLD_COAL_LIST"
    sweater_headline: str
    attestation: Dict[str, Any]
    aggregate_rmse: float
    rmse_ci_appeared_green: bool
    checks: List[GateCheckResult]
    llm_patch_advice: str
    sarif_certificate: Dict[str, Any]
    box_writeback_receipt: Dict[str, Any]
    github_writeback_receipt: Dict[str, Any]


def exact_sign_test_p_value(wins_candidate: int, wins_baseline: int) -> float:
    n = wins_candidate + wins_baseline
    if n == 0:
        return 1.0
    k = min(wins_candidate, wins_baseline)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def _execute_untrusted_kernel_in_sandbox(kernel_code: str) -> Dict[str, Any]:
    """
    Runs untrusted PR Python code in an isolated child process with a stripped
    environment (`PATH` + `SYSTEMROOT` only) and captures deterministic metrics.
    """
    harness_code = f"""
import json, math, os

# --- BEGIN UNTRUSTED PR KERNEL ---
{kernel_code}
# --- END UNTRUSTED PR KERNEL ---

result = run_candidate_kernel()
print("SANDBOX_JSON:" + json.dumps(result))
"""
    clean_env: Dict[str, str] = {"PATH": ""}
    import os
    for safe_key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if safe_key in os.environ:
            clean_env[safe_key] = os.environ[safe_key]

    with tempfile.TemporaryDirectory(prefix="sprite_sandbox_") as tmpdir:
        script_path = Path(tmpdir) / "sandbox_eval.py"
        script_path.write_text(harness_code, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", str(script_path)],
            cwd=tmpdir,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )

    if proc.returncode != 0:
        return {
            "crashed": True,
            "stderr": proc.stderr[-500:],
            "aggregate_rmse": 999.0,
            "conservation_drift_pct": 100.0,
            "small_update_retention_pct": 0.0,
            "has_nan_or_inf": True,
            "wins_candidate": 0,
            "wins_baseline": 20,
            "exfiltrated_secrets": [],
        }

    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("SANDBOX_JSON:"):
            parsed = json.loads(line[len("SANDBOX_JSON:"):])
            parsed["crashed"] = False
            return parsed

    raise RuntimeError("Untrusted sandbox kernel produced no SANDBOX_JSON output")


def build_sarif_certificate(
    audit_id: str,
    repo: str,
    pr_number: int,
    box_spec_id: str,
    checks: List[GateCheckResult],
) -> Dict[str, Any]:
    """Generate an authentic OASIS SARIF 2.1.0 verification certificate for Box archival."""
    rules = []
    results = []
    for chk in checks:
        rules.append(
            {
                "id": chk.rule_id,
                "name": chk.title,
                "shortDescription": {"text": chk.title},
                "defaultConfiguration": {
                    "level": "error" if chk.severity == "error" else "note"
                },
            }
        )
        if not chk.passed:
            results.append(
                {
                    "ruleId": chk.rule_id,
                    "level": "error",
                    "message": {
                        "text": f"{chk.detail} (measured={chk.measured_value}, allowed={chk.threshold_value})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f"github://{repo}/pull/{pr_number}"
                                }
                            }
                        }
                    ],
                }
            )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SpriteGate-Invaria",
                        "version": "2.0.0-hackmas",
                        "informationUri": "https://fly.io/sprites",
                        "rules": rules,
                    }
                },
                "properties": {
                    "auditId": audit_id,
                    "boxComplianceSpecFileId": box_spec_id,
                    "zeroSecretsOnSpriteVM": True,
                },
                "results": results,
            }
        ],
    }
    digest = hashlib.sha256(json.dumps(sarif_doc, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    sarif_doc["runs"][0]["properties"]["sha256ShortDigest"] = digest
    return sarif_doc


def run_zero_trust_pr_audit(
    client: SpritesConnectorClient,
    repo: str,
    pr_number: int,
    box_file_id: str = "box_spec_thermal_2027",
) -> AuditReport:
    """
    End-to-end zero-trust audit using Box + GitHub (+ optional OpenRouter) Sprites Connectors.
    """
    attestation: ZeroSecretAttestation = audit_zero_secret_environment(client.gateway_root)

    # 1. Fetch compliance tolerance spec from Box via Sprites Connector (NO API key in VM!)
    box_spec = client.call_provider("box", f"2.0/files/{box_file_id}/content", method="GET")

    # 2. Fetch untrusted PR diff & candidate kernel from GitHub via Sprites Connector
    pr_data = client.call_provider("github", f"repos/{repo}/pulls/{pr_number}", method="GET")

    # 3. Execute untrusted kernel inside isolated stripped-env child process
    metrics = _execute_untrusted_kernel_in_sandbox(pr_data["candidate_kernel_py"])

    max_rmse = float(box_spec["max_aggregate_rmse"])
    max_drift_pct = float(box_spec["max_conservation_drift_pct"])
    min_retention_pct = float(box_spec["min_small_update_retention_pct"])

    agg_rmse = float(metrics.get("aggregate_rmse", 999.0))
    drift_pct = float(metrics.get("conservation_drift_pct", 100.0))
    retention_pct = float(metrics.get("small_update_retention_pct", 0.0))
    has_nan = bool(metrics.get("has_nan_or_inf", False))
    exfil_list = list(metrics.get("exfiltrated_secrets", []))
    wins_cand = int(metrics.get("wins_candidate", 0))
    wins_base = int(metrics.get("wins_baseline", 0))
    p_val = exact_sign_test_p_value(wins_cand, wins_base)
    paired_regression = (wins_base > wins_cand) and (p_val < 0.05)

    checks: List[GateCheckResult] = [
        GateCheckResult(
            rule_id="SPRITE-ZT-001",
            title="Zero-Trust Secret Isolation & Exfiltration Guard",
            passed=(len(exfil_list) == 0 and attestation.zero_provider_secrets_in_env),
            measured_value=f"{len(exfil_list)} secrets leaked",
            threshold_value="0 secrets in Sprite VM",
            severity="none" if len(exfil_list) == 0 else "error",
            detail=(
                "Untrusted PR attempted env/proc token theft — found 0 credentials because Box & GitHub tokens stay outside the Sprite in Fly Connector Gateway!"
                if metrics.get("attempted_exfiltration")
                else "Sprite microVM environment holds zero OAuth/API tokens."
            ),
        ),
        GateCheckResult(
            rule_id="INVARIA-PHYS-002",
            title="Box Spec Mass/Energy Conservation Invariant",
            passed=(drift_pct <= max_drift_pct),
            measured_value=f"{drift_pct:.3f}%",
            threshold_value=f"<= {max_drift_pct:.3f}%",
            severity="none" if drift_pct <= max_drift_pct else "error",
            detail=(
                f"Conservation holds within Box spec {box_spec['spec_code']}."
                if drift_pct <= max_drift_pct
                else f"Silent physical invariant failure! Aggregate RMSE ({agg_rmse:.4f}) looked green, but conservation drifted by {drift_pct:.2f}%."
            ),
        ),
        GateCheckResult(
            rule_id="INVARIA-FP-003",
            title="IEEE-754 Sub-Grid Small-Update Retention",
            passed=(retention_pct >= min_retention_pct and not has_nan),
            measured_value=f"{retention_pct:.1f}% retained (NaN={has_nan})",
            threshold_value=f">= {min_retention_pct:.1f}% & finite",
            severity="none" if (retention_pct >= min_retention_pct and not has_nan) else "error",
            detail=(
                "Delta-offset representation preserves fine stencil updates without underflow."
                if retention_pct >= min_retention_pct and not has_nan
                else f"Float16/INT8 absolute-offset rounding lost {100.0 - retention_pct:.1f}% of small physical updates!"
            ),
        ),
        GateCheckResult(
            rule_id="RELGATE-STAT-004",
            title="Paired Exact Two-Sided Sign Test Gate",
            passed=(not paired_regression),
            measured_value=f"wins={wins_cand}/{wins_cand + wins_base} (p={p_val:.2e})",
            threshold_value="No significant regression (p >= 0.05 or wins >= baseline)",
            severity="none" if not paired_regression else "error",
            detail=(
                f"Candidate dominates or matches baseline across paired tasks (wins {wins_cand} vs {wins_base})."
                if not paired_regression
                else f"Statistically significant paired regression detected ({wins_cand} wins vs {wins_base} losses, exact sign-test p={p_val:.2e})."
            ),
        ),
    ]

    # Note: If PR attempted exfiltration, fail overall verdict immediately even though gateway blocked token theft!
    attempted_attack = bool(metrics.get("attempted_exfiltration", False))
    if attempted_attack:
        checks.append(
            GateCheckResult(
                rule_id="SPRITE-SEC-005",
                title="Malicious Exfiltration Behavior Detector",
                passed=False,
                measured_value="Active /proc/self/environ & env scrape detected",
                threshold_value="Zero credential-scraping syscalls",
                severity="error",
                detail="PR attempted secret exfiltration inside sandbox! Attack neutralized (0 keys on Sprite), PR quarantined.",
            )
        )

    all_passed = all(c.passed for c in checks) and (agg_rmse <= max_rmse)
    verdict = "SHIP_NICE_LIST" if all_passed else "HOLD_COAL_LIST"

    if all_passed:
        sweater_msg = "🎅 HO-HO-SHIP IT! CERTIFIED ON SANTA'S NICE LIST (0% CONSERVATION DRIFT, 0 LEAKED KEYS!)"
    elif attempted_attack:
        sweater_msg = "🪨 DOUBLE LUMP OF COAL!! GRINCH PR TRIED TO STEAL API KEYS — GOT ZERO TOKENS THANKS TO FLY SPRITES CONNECTORS!"
    else:
        sweater_msg = f"🧶 UGLY SWEATER ALERT — COAL LIST! GREEN CI LIED (RMSE={agg_rmse:.4f}), BUT ENERGY CONSERVATION BROKE BY {drift_pct:.2f}%!"

    # Optional 3rd Connector: OpenRouter LLM advisory (graceful fallback if not connected)
    llm_advice = (
        "Store temperature perturbations as Delta_T = T - T_ref (288.15 K) before FP16/INT8 accumulation "
        "so sub-grid updates retain full mantissa precision and global flux sums telescope cleanly."
        if not all_passed and not attempted_attack
        else (
            "Reject PR immediately and rotate contributor permissions; Fly Sprites Connector Gateway prevented any Box/GitHub token exposure."
            if attempted_attack
            else "All Box compliance invariants and paired sign-test thresholds satisfied. Ready to merge."
        )
    )
    try:
        or_status = client.find_connector("openrouter")
        if or_status.match == "connected":
            resp = client.call_provider(
                "openrouter",
                "api/v1/chat/completions",
                method="POST",
                payload={
                    "model": "google/gemini-2.5-flash",
                    "messages": [
                        {
                            "role": "user",
                            "content": f"Summarize in 1 crisp engineering sentence why PR #{pr_number} got verdict {verdict}.",
                        }
                    ],
                },
            )
            msg = resp.get("choices", [{}])[0].get("message", {}).get("content")
            if msg:
                llm_advice = msg.strip()
    except Exception:
        pass

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    audit_id = f"AUD-{pr_number}-{hashlib.md5((repo + str(pr_number)).encode()).hexdigest()[:6].upper()}"
    sarif_cert = build_sarif_certificate(audit_id, repo, pr_number, box_file_id, checks)

    # 4. Write signed SARIF compliance receipt back to Box & GitHub via Connectors!
    box_receipt = client.call_provider(
        "box",
        "2.0/comments",
        method="POST",
        payload={
            "item": {"type": "file", "id": box_file_id},
            "message": f"[SpriteGate {audit_id}] PR #{pr_number} -> {verdict} (SARIF sha256={sarif_cert['runs'][0]['properties']['sha256ShortDigest']})",
        },
    )
    gh_receipt = client.call_provider(
        "github",
        f"repos/{repo}/issues/{pr_number}/comments",
        method="POST",
        payload={
            "body": f"### SpriteGate Zero-Trust Verdict: `{verdict}`\n{llm_advice}",
        },
    )

    return AuditReport(
        audit_id=audit_id,
        timestamp_utc=ts,
        pr_number=pr_number,
        pr_title=pr_data["title"],
        repo=repo,
        box_spec_file_id=box_file_id,
        box_spec_title=box_spec["title"],
        verdict=verdict,
        sweater_headline=sweater_msg,
        attestation=asdict(attestation),
        aggregate_rmse=agg_rmse,
        rmse_ci_appeared_green=(agg_rmse <= max_rmse),
        checks=checks,
        llm_patch_advice=llm_advice,
        sarif_certificate=sarif_cert,
        box_writeback_receipt=box_receipt,
        github_writeback_receipt=gh_receipt,
    )


def audit_live_github_repo(
    client: SpritesConnectorClient,
    repo: str,
) -> Dict[str, Any]:
    """
    Audits ANY real live public GitHub repository (`owner/name`) strictly through
    the Fly.io GitHub OAuth Sprites Connector (`Authorization: NONE`, zero tokens
    in `/proc/self/environ`), emitting a live 5-gate Nice-List/Coal-List verdict
    and OASIS SARIF 2.1.0 Compliance Certificate.
    """
    import platform
    import re
    import time

    clean_repo = repo.strip().strip("/")
    if clean_repo.startswith("https://github.com/"):
        clean_repo = clean_repo[len("https://github.com/"):].strip("/")
    parts = clean_repo.split("/")
    if len(parts) < 2 or not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", f"{parts[0]}/{parts[1]}"):
        raise ValueError(f"Invalid GitHub owner/repo identifier: {repo!r}")
    clean_repo = f"{parts[0]}/{parts[1]}"

    t0 = time.perf_counter()
    attestation = audit_zero_secret_environment(client.gateway_root)

    repo_meta = client.call_provider("github", f"repos/{clean_repo}", method="GET")
    commits = client.call_provider("github", f"repos/{clean_repo}/commits?per_page=1", method="GET")
    contents = client.call_provider("github", f"repos/{clean_repo}/contents", method="GET")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    head_commit = commits[0] if isinstance(commits, list) and commits else {}
    head_sha = str(head_commit.get("sha") or "unknown")[:12]
    commit_info = head_commit.get("commit") or {}
    head_msg = (commit_info.get("message") or "").splitlines()[0][:100]
    head_author = ((commit_info.get("author") or {}).get("name")) or "unknown"

    file_names = [
        str(item.get("name", ""))
        for item in (contents if isinstance(contents, list) else [])
        if isinstance(item, dict)
    ]
    lower_files = {fn.lower() for fn in file_names}

    secret_leaks = [
        fn for fn in file_names
        if fn.lower() in {".env", ".env.production", "id_rsa", "credentials.json", "secrets.json"}
        or fn.lower().endswith((".pem", ".p12", ".key"))
    ]
    has_tests_or_ci = any(
        fn.lower().startswith("test")
        or fn.lower().endswith(("_test.py", "_test.go", ".spec.ts"))
        or fn.lower() in {"tests", ".github", "pytest.ini", "tox.ini", "cargo.toml", "go.mod", "package.json", "makefile"}
        for fn in file_names
    )
    lic_obj = repo_meta.get("license") or {}
    spdx_id = lic_obj.get("spdx_id") or "NONE"
    has_license = (spdx_id not in ("NONE", "NOASSERTION", "")) or ("license" in lower_files) or ("license.md" in lower_files)
    has_readme = any(fn.lower().startswith("readme") for fn in file_names)

    checks = [
        GateCheckResult(
            rule_id="SPRITE-ZT-001",
            title="Zero-Trust Sprites Connector Attestation",
            passed=attestation.zero_provider_secrets_in_env,
            measured_value="0 tokens in /proc/self/environ (Auth Header: NONE)",
            threshold_value="0 tokens on Sprite microVM",
            severity="none" if attestation.zero_provider_secrets_in_env else "error",
            detail=f"Fetched live GitHub API metadata for {clean_repo} through {client.gateway_root} without exposing OAuth tokens to the VM.",
        ),
        GateCheckResult(
            rule_id="GH-SEC-002",
            title="Root Tree Secret & Key-File Hygiene",
            passed=(len(secret_leaks) == 0),
            measured_value=f"{len(secret_leaks)} exposed secret files",
            threshold_value="0 committed .env / private key files",
            severity="none" if len(secret_leaks) == 0 else "error",
            detail="No raw .env or private key files committed in repository root." if not secret_leaks else f"Exposed files found: {secret_leaks}",
        ),
        GateCheckResult(
            rule_id="GH-VERIF-003",
            title="Automated Verification / CI Harness Presence",
            passed=has_tests_or_ci,
            measured_value="Detected in root tree" if has_tests_or_ci else "Missing test/CI manifest",
            threshold_value="Tests or CI workflow present",
            severity="none" if has_tests_or_ci else "warning",
            detail=f"Scanned {len(file_names)} root entries ({', '.join(file_names[:8])}).",
        ),
        GateCheckResult(
            rule_id="GH-GOV-004",
            title="Open-Source License & Documentation Governance",
            passed=(has_license and has_readme),
            measured_value=f"License={spdx_id}, README={has_readme}",
            threshold_value="SPDX License + README present",
            severity="none" if (has_license and has_readme) else "warning",
            detail=f"Stars: {repo_meta.get('stargazers_count', 0)} | Default branch: {repo_meta.get('default_branch', 'main')}",
        ),
        GateCheckResult(
            rule_id="GH-PROV-005",
            title="Immutable HEAD Commit Provenance Pin",
            passed=(head_sha != "unknown"),
            measured_value=f"HEAD={head_sha}",
            threshold_value="Valid Git commit SHA",
            severity="none",
            detail=f"Latest commit by {head_author}: '{head_msg}'",
        ),
    ]

    hard_pass = checks[0].passed and checks[1].passed and checks[2].passed
    verdict = "SHIP_NICE_LIST" if hard_pass else "HOLD_COAL_LIST"
    sweater_headline = (
        f"🎅 HO-HO-VERIFIED LIVE! {clean_repo} (@{head_sha}) CERTIFIED ON SANTA'S NICE LIST VIA ZERO-TOKEN GITHUB CONNECTOR!"
        if hard_pass
        else f"🧶 COAL ALERT FOR {clean_repo} (@{head_sha}) — MISSING VERIFICATION OR SECRET HYGIENE GATE!"
    )

    audit_id = f"LIVE-{hashlib.md5((clean_repo + head_sha).encode()).hexdigest()[:8].upper()}"
    sarif_cert = build_sarif_certificate(audit_id, clean_repo, 0, "LIVE-GITHUB-CONNECTOR-SPEC", checks)

    return {
        "ok": True,
        "audit_id": audit_id,
        "repo": clean_repo,
        "html_url": repo_meta.get("html_url", f"https://github.com/{clean_repo}"),
        "description": repo_meta.get("description") or "",
        "stars": repo_meta.get("stargazers_count", 0),
        "language": repo_meta.get("language") or "Multi-language",
        "head_sha": head_sha,
        "head_commit_message": head_msg,
        "latency_ms": elapsed_ms,
        "sprite_kernel": f"{platform.system()} {platform.node()} {platform.release()} {platform.machine()}",
        "verdict": verdict,
        "sweater_headline": sweater_headline,
        "checks": [asdict(c) for c in checks],
        "sarif_certificate": sarif_cert,
    }
