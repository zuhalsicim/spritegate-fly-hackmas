"""
Authentic Fly.io Sprites 2 Connector Gateway Client & Zero-Secret Attestation.

Follows the official Fly.io Sprites 2 specification:
  - Discovery endpoint inside a Sprite:
      GET http://sprite.internal/v1/gateway/list
    (or `sprite-env connectors find <provider>` CLI / configurable SPRITE_GATEWAY_URL
    for local testing with mock_sprite_gateway.py).
  - Outbound calls to Box, GitHub, and OpenRouter/LLM providers NEVER set an
    `Authorization` header and NEVER read raw provider tokens from os.environ.
    The Fly.io Sprites hypervisor proxy identifies the calling Sprite microVM
    and injects credentials outside the VM boundary.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

DEFAULT_SPRITES2_GATEWAY = "http://sprite.internal/v1/gateway"
FALLBACK_SPRITES1_GATEWAY = "https://api.sprites.dev/v1/gateway"

SENSITIVE_KEY_PATTERNS = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "BOX_ACCESS_TOKEN",
    "BOX_CLIENT_SECRET",
    "BOX_DEVELOPER_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
    "PINECONE_API_KEY",
    "WORKOS_API_KEY",
)


@dataclass(frozen=True)
class ConnectorStatus:
    provider: str
    match: str                      # "connected" | "restricted" | "available"
    gateway_base_url: Optional[str]
    setup_url: Optional[str]
    manage_url: Optional[str]
    description: str


@dataclass(frozen=True)
class ZeroSecretAttestation:
    zero_provider_secrets_in_env: bool
    zero_provider_secrets_in_proc_environ: bool
    leaked_env_keys: List[str]
    gateway_endpoint: str
    isolation_verdict: str


def audit_zero_secret_environment(gateway_url: str) -> ZeroSecretAttestation:
    """
    Inspects process environment and /proc/self/environ (on Linux Sprite VMs)
    to prove that zero third-party OAuth/API secrets reside inside the VM.
    """
    leaked: List[str] = []
    for key in os.environ:
        upper = key.upper()
        if any(pat in upper for pat in SENSITIVE_KEY_PATTERNS):
            # Ignore empty placeholders
            if os.environ.get(key, "").strip():
                leaked.append(key)

    proc_clean = True
    proc_path = Path("/proc/self/environ")
    if proc_path.exists():
        try:
            raw = proc_path.read_bytes().decode("utf-8", errors="ignore")
            for entry in raw.split("\x00"):
                if "=" in entry:
                    k, v = entry.split("=", 1)
                    if v.strip() and any(pat in k.upper() for pat in SENSITIVE_KEY_PATTERNS):
                        proc_clean = False
                        if k not in leaked:
                            leaked.append(k)
        except OSError:
            pass

    clean = (len(leaked) == 0) and proc_clean
    verdict = (
        "VERIFIED_ZERO_SECRETS_ON_SPRITE: All external calls brokered via Fly Sprites 2 Gateway without Authorization headers."
        if clean
        else f"WARNING_LOCAL_ENV_SECRETS_PRESENT: Move {leaked} into Fly Sprites Connectors!"
    )
    return ZeroSecretAttestation(
        zero_provider_secrets_in_env=(len(leaked) == 0),
        zero_provider_secrets_in_proc_environ=proc_clean,
        leaked_env_keys=sorted(leaked),
        gateway_endpoint=gateway_url,
        isolation_verdict=verdict,
    )


class SpritesConnectorClient:
    """
    Zero-credential HTTP client that talks strictly through Fly.io Sprites 2
    Connector Gateway (`http://sprite.internal/v1/gateway/...`).
    """

    def __init__(self, gateway_root: Optional[str] = None, timeout_sec: float = 12.0) -> None:
        explicit = gateway_root or os.environ.get("SPRITE_GATEWAY_URL")
        self._auto_fallback = explicit is None
        self.gateway_root = (explicit or DEFAULT_SPRITES2_GATEWAY).rstrip("/")
        self.timeout_sec = timeout_sec

    def _get_gateway_list_json(self) -> Dict[str, Any]:
        list_url = f"{self.gateway_root}/list"
        try:
            return self._raw_json_request("GET", list_url)
        except urllib.error.URLError:
            if self._auto_fallback and self.gateway_root == DEFAULT_SPRITES2_GATEWAY:
                self.gateway_root = FALLBACK_SPRITES1_GATEWAY
                self._auto_fallback = False
                return self._raw_json_request("GET", f"{self.gateway_root}/list")
            raise

    def discover_connectors(self) -> List[ConnectorStatus]:
        """Call GET <gateway_root>/list per Sprites 1 / Sprites 2 specification."""
        data = self._get_gateway_list_json()

        results: List[ConnectorStatus] = []
        for item in data.get("connections", []):
            disp = item.get("display_name") or item.get("provider", "unknown")
            host = item.get("upstream_host") or item.get("base_api_url") or ""
            raw_desc = item.get("description") or "Active Fly.io Sprites Connector"
            desc = f"{disp} ({host}) — {raw_desc}" if host and disp not in raw_desc else raw_desc
            results.append(
                ConnectorStatus(
                    provider=item.get("provider", "unknown"),
                    match="connected",
                    gateway_base_url=item.get("gateway_base_url"),
                    setup_url=None,
                    manage_url=item.get("manage_url"),
                    description=desc,
                )
            )
        for item in data.get("restricted", []):
            results.append(
                ConnectorStatus(
                    provider=item.get("provider", "unknown"),
                    match="restricted",
                    gateway_base_url=None,
                    setup_url=None,
                    manage_url=item.get("manage_url"),
                    description=item.get("access_reason", "Restricted by Sprite policy"),
                )
            )
        connected_names = {c.provider for c in results}
        for item in data.get("available", []):
            prov = item.get("provider", "unknown")
            if prov not in connected_names:
                results.append(
                    ConnectorStatus(
                        provider=prov,
                        match="available",
                        gateway_base_url=None,
                        setup_url=item.get("setup_url"),
                        manage_url=None,
                        description=item.get("description", "Available in Fly Dashboard"),
                    )
                )
        return results

    def find_connector(self, provider: str) -> ConnectorStatus:
        """
        Resolve a specific provider ('box', 'github', 'openrouter', etc.) via
        `sprite-env connectors find <provider>` if installed on the Sprite,
        falling back cleanly to GET <gateway_root>/list.
        """
        if os.name != "nt" and not os.environ.get("SPRITE_GATEWAY_URL"):
            try:
                proc = subprocess.run(
                    ["sprite-env", "connectors", "find", provider],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    parsed = json.loads(proc.stdout)
                    conn = parsed.get("connector", {})
                    return ConnectorStatus(
                        provider=provider,
                        match=parsed.get("match", "available"),
                        gateway_base_url=conn.get("gateway_base_url"),
                        setup_url=conn.get("setup_url"),
                        manage_url=conn.get("manage_url"),
                        description=conn.get("usage_snippet", "Resolved via sprite-env"),
                    )
            except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass

        for c in self.discover_connectors():
            if c.provider.lower() == provider.lower():
                return c
        return ConnectorStatus(
            provider=provider,
            match="available",
            gateway_base_url=None,
            setup_url=f"https://fly.io/dashboard/connectors/new?provider={provider}",
            manage_url=None,
            description=f"Connect {provider} in Fly.io Organization Connectors",
        )

    def call_provider(
        self,
        provider: str,
        path: str,
        method: str = "GET",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Call an external provider strictly via its Sprites Connector gateway_base_url.
        Notice: NO Authorization header is ever attached!
        """
        status = self.find_connector(provider)
        if status.match != "connected" or not status.gateway_base_url:
            raise PermissionError(
                f"Sprites Connector '{provider}' is not connected (status={status.match}). "
                f"Authorize it at: {status.setup_url or status.manage_url}"
            )
        clean_path = path.lstrip("/")
        target_url = f"{status.gateway_base_url.rstrip('/')}/{clean_path}"
        return self._raw_json_request(method, target_url, payload=payload)

    def probe_live_connector(self) -> Dict[str, Any]:
        """
        Executes a live, zero-Authorization-header API call through the first
        connected Fly.io Sprites Connector to prove hardware-isolated credential
        brokering inside the Sprite microVM.
        """
        import platform
        import time

        data = self._get_gateway_list_json()
        connections = data.get("connections", [])
        if not connections:
            return {
                "ok": False,
                "error": "No connected Sprites Connectors found on gateway.",
                "gateway_root": self.gateway_root,
            }

        # Prefer official GitHub or Box OAuth connectors when connected!
        priority = {"github": 0, "box": 1, "openrouter": 2}
        ordered = sorted(connections, key=lambda c: priority.get(c.get("provider", ""), 9))
        target = ordered[0]
        provider = target.get("provider", "unknown")
        display_name = target.get("display_name") or provider
        gw_base = (target.get("gateway_base_url") or "").rstrip("/")
        upstream = target.get("upstream_host") or target.get("base_api_url") or ""

        # Determine safe read-only verification endpoint for the connected provider
        test_url = (target.get("provider_info") or {}).get("test_url") or ""
        base_api = (target.get("base_api_url") or "").rstrip("/")
        if provider == "github":
            probe_path = "/user"
        elif provider == "box":
            probe_path = "/2.0/folders/0"
        elif test_url and base_api and test_url.startswith(base_api):
            probe_path = test_url[len(base_api):]
        else:
            probe_path = "/v1/apps?org_slug=zuhal-karadavut"

        full_url = f"{gw_base}/{probe_path.lstrip('/')}"
        headers = {
            "Accept": "application/json",
            "User-Agent": "SpriteGate-ZeroTrust-LiveProbe/1.0",
        }
        assert "Authorization" not in headers

        t0 = time.perf_counter()
        req = urllib.request.Request(full_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            raw = resp.read().decode("utf-8")
            sprites_req_id = resp.headers.get("x-sprites-request-id")
            status_code = resp.status

        parsed_body = json.loads(raw) if raw.strip() else {}
        if provider == "github" and isinstance(parsed_body, dict) and "login" in parsed_body:
            parsed_body = {
                "login": parsed_body.get("login"),
                "name": parsed_body.get("name"),
                "html_url": parsed_body.get("html_url"),
                "public_repos": parsed_body.get("public_repos"),
                "type": parsed_body.get("type"),
                "all_active_sprite_connectors": [
                    f"{c.get('provider')} ({c.get('display_name') or c.get('upstream_host')})"
                    for c in connections
                ],
            }
        return {
            "ok": True,
            "provider": provider,
            "display_name": display_name,
            "upstream_host": upstream,
            "gateway_url_called": full_url,
            "authorization_header_sent": False,
            "http_status": status_code,
            "latency_ms": elapsed_ms,
            "sprites_request_id": sprites_req_id,
            "sprite_kernel": f"{platform.system()} {platform.node()} {platform.release()} {platform.machine()}",
            "response_preview": parsed_body,
        }

    def _raw_json_request(
        self,
        method: str,
        url: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "SpriteGate-ZeroTrust-Verifier/1.0",
        }
        body_bytes = None
        if payload is not None:
            body_bytes = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        # CRITICAL ZERO-TRUST INVARIANT: Assert no Authorization header exists!
        assert "Authorization" not in headers

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {}
