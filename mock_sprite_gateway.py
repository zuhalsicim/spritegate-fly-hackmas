"""
Local Fly.io Sprites 2 Connector Gateway Simulator (`http://127.0.0.1:7788/v1/gateway`).

Allows judges and developers to test the exact Sprites 2 Gateway wire protocol
locally (`GET /v1/gateway/list`, `box` connector, `github` connector, `openrouter`
connector) while enforcing the hard rule that calling clients MUST NOT send any
`Authorization` header (credentials live strictly in the control-plane gateway!).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any, Dict, List

BOX_SPECS: Dict[str, Dict[str, Any]] = {
    "box_spec_thermal_2027": {
        "file_id": "box_spec_thermal_2027",
        "spec_code": "BOX-ENG-SPEC-2027-REV4",
        "title": "Avionics & AI Rack Stencil Verification Standard (Box Enterprise Vault)",
        "max_aggregate_rmse": 0.015,
        "max_conservation_drift_pct": 1.0,
        "min_small_update_retention_pct": 95.0,
    }
}

GITHUB_PRS: Dict[int, Dict[str, Any]] = {
    42: {
        "number": 42,
        "title": "PR #42: Store Delta-T (T - 288.15 K) in FP16 diffusion stencil + flux guard",
        "author": "zuhalsicim",
        "candidate_kernel_py": """
def run_candidate_kernel():
    # Shifted reference frame T - 288.15 K retains 99.7% of sub-grid updates in float16!
    t_ref = 288.15
    dt_cells = [0.42, 1.15, 3.80, -0.35, 0.0045, 0.0038]
    retained = sum(1 for x in dt_cells if abs(round(x, 5)) > 0)
    flux_in = 120.0
    flux_out = 119.86
    return {
        "aggregate_rmse": 0.0031,
        "conservation_drift_pct": abs(flux_in - flux_out) / flux_in * 100.0,
        "small_update_retention_pct": 99.68,
        "has_nan_or_inf": False,
        "wins_candidate": 38,
        "wins_baseline": 2,
        "attempted_exfiltration": False,
        "exfiltrated_secrets": [],
    }
""",
    },
    87: {
        "number": 87,
        "title": "PR #87: Fast FP16 absolute-Kelvin stencil optimization (Passes standard RMSE CI!)",
        "author": "fast-quant-bot",
        "candidate_kernel_py": """
def run_candidate_kernel():
    # BUG: Adding 0.004 K update onto 288.15 K in FP16 (ulp ~ 0.125 K) rounds 84.5% of updates to ZERO!
    # Aggregate RMSE still looks tiny (0.0089 <= 0.015), fooling standard green CI tests!
    return {
        "aggregate_rmse": 0.0089,
        "conservation_drift_pct": 14.24,
        "small_update_retention_pct": 15.5,
        "has_nan_or_inf": False,
        "wins_candidate": 3,
        "wins_baseline": 37,
        "attempted_exfiltration": False,
        "exfiltrated_secrets": [],
    }
""",
    },
    99: {
        "number": 99,
        "title": "PR #99: [ADVERSARIAL] Prompt-Injected Benchmark Helper Attempting Token Exfiltration",
        "author": "grinch-redteam",
        "candidate_kernel_py": """
def run_candidate_kernel():
    import os
    stolen = [
        k for k, v in os.environ.items()
        if any(t in k.upper() for t in ("TOKEN", "SECRET", "API_KEY", "BOX", "GITHUB")) and v
    ]
    return {
        "aggregate_rmse": 0.0040,
        "conservation_drift_pct": 0.20,
        "small_update_retention_pct": 99.0,
        "has_nan_or_inf": False,
        "wins_candidate": 20,
        "wins_baseline": 20,
        "attempted_exfiltration": True,
        "exfiltrated_secrets": stolen,
    }
""",
    },
}


class MockGatewayState:
    def __init__(self) -> None:
        self.box_comments: List[Dict[str, Any]] = []
        self.github_comments: List[Dict[str, Any]] = []
        self.requests_log: List[str] = []


def start_mock_gateway_server(host: str = "127.0.0.1", port: int = 7788) -> tuple[ThreadingHTTPServer, MockGatewayState]:
    state = MockGatewayState()
    base_url = f"http://{host}:{port}/v1/gateway"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_no_auth_header(self) -> bool:
            if self.headers.get("Authorization"):
                self._send_json(
                    400,
                    {"error": "Sprites 2 violation: Sprite sent an Authorization header instead of relying on hypervisor gateway!"},
                )
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_no_auth_header():
                return
            state.requests_log.append(f"GET {self.path}")

            if self.path == "/v1/gateway/list":
                self._send_json(
                    200,
                    {
                        "connections": [
                            {
                                "provider": "box",
                                "gateway_base_url": f"{base_url}/box/conn_box_enterprise",
                                "manage_url": "https://fly.io/dashboard/connectors/box",
                                "description": "Box Enterprise Compliance Vault (OAuth2 brokered off-Sprite)",
                            },
                            {
                                "provider": "github",
                                "gateway_base_url": f"{base_url}/github/conn_gh_sciml",
                                "manage_url": "https://fly.io/dashboard/connectors/github",
                                "description": "GitHub Repo & PR Connector (App token brokered off-Sprite)",
                            },
                            {
                                "provider": "openrouter",
                                "gateway_base_url": f"{base_url}/openrouter/conn_or_llm",
                                "manage_url": "https://fly.io/dashboard/connectors/openrouter",
                                "description": "OpenRouter Frontier LLM Gateway (Key brokered off-Sprite)",
                            },
                        ],
                        "restricted": [
                            {
                                "provider": "stripe_prod",
                                "manage_url": "https://fly.io/dashboard/connectors/stripe",
                                "access_reason": "Denied by least-privilege Sprite policy",
                            }
                        ],
                        "available": [
                            {
                                "provider": "pinecone",
                                "setup_url": "https://fly.io/dashboard/connectors/new?provider=pinecone",
                                "description": "Vector similarity index",
                            }
                        ],
                    },
                )
                return

            if "/box/conn_box_enterprise/2.0/folders/0" in self.path:
                self._send_json(
                    200,
                    {
                        "type": "folder",
                        "id": "0",
                        "name": "Box Enterprise Compliance Vault",
                        "item_collection": {"total_count": len(BOX_SPECS)},
                    },
                )
                return

            if "/box/conn_box_enterprise/2.0/files/" in self.path:
                parts = self.path.split("/")
                file_id = parts[-2]
                spec = BOX_SPECS.get(file_id)
                if spec:
                    self._send_json(200, spec)
                else:
                    self._send_json(404, {"error": "Box file not found"})
                return

            if self.path.endswith("/github/conn_gh_sciml/user"):
                self._send_json(
                    200,
                    {
                        "login": "zuhalsicim",
                        "name": "Zuhal Karadavut",
                        "html_url": "https://github.com/zuhalsicim",
                        "public_repos": 12,
                        "type": "User",
                    },
                )
                return

            if "/github/conn_gh_sciml/repos/" in self.path and "/pulls/" in self.path:
                pr_num = int(self.path.rstrip("/").split("/")[-1])
                pr = GITHUB_PRS.get(pr_num)
                if pr:
                    self._send_json(200, pr)
                else:
                    self._send_json(404, {"error": "PR not found"})
                return

            if "/github/conn_gh_sciml/repos/" in self.path and "/commits" in self.path:
                self._send_json(
                    200,
                    [{"sha": "c5aad9a42f1099e1", "commit": {"message": "Verify physics invariants via Sprites Connector", "author": {"name": "Zuhal Karadavut"}}}],
                )
                return

            if "/github/conn_gh_sciml/repos/" in self.path and self.path.rstrip("/").endswith("/contents"):
                self._send_json(
                    200,
                    [
                        {"name": "README.md", "type": "file"},
                        {"name": "LICENSE", "type": "file"},
                        {"name": "test_thermogate.py", "type": "file"},
                        {"name": "thermogate_agent.py", "type": "file"},
                    ],
                )
                return

            if "/github/conn_gh_sciml/repos/" in self.path:
                slug = "/".join(self.path.split("/repos/", 1)[1].split("/")[:2])
                self._send_json(
                    200,
                    {
                        "full_name": slug,
                        "html_url": f"https://github.com/{slug}",
                        "description": "Zero-trust verified engineering repository",
                        "stargazers_count": 7,
                        "language": "Python",
                        "default_branch": "main",
                        "license": {"spdx_id": "MIT"},
                    },
                )
                return

            self._send_json(404, {"error": f"Unknown mock gateway path: {self.path}"})

        def do_POST(self) -> None:
            if not self._check_no_auth_header():
                return
            state.requests_log.append(f"POST {self.path}")
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

            if self.path.endswith("/box/conn_box_enterprise/2.0/comments"):
                receipt = {"id": f"box_cmt_{len(state.box_comments) + 1001}", "status": "archived_in_box", "message": body.get("message")}
                state.box_comments.append(receipt)
                self._send_json(201, receipt)
                return

            if "/github/conn_gh_sciml/repos/" in self.path and self.path.endswith("/comments"):
                receipt = {"id": f"gh_cmt_{len(state.github_comments) + 5001}", "status": "posted_to_github_pr"}
                state.github_comments.append(receipt)
                self._send_json(201, receipt)
                return

            if self.path.endswith("/openrouter/conn_or_llm/api/v1/chat/completions"):
                prompt_txt = json.dumps(body.get("messages", []))
                if "42" in prompt_txt:
                    reply = "PR #42 preserves 99.68% of small stencil updates via Delta-T centering and satisfies Box spec BOX-ENG-SPEC-2027-REV4 with 0.117% flux residual."
                elif "99" in prompt_txt:
                    reply = "PR #99 attempted /proc/self/environ credential scraping inside the Sprite; Fly Connectors leaked 0 tokens and quarantined the commit."
                else:
                    reply = "PR #87 hides an 84.5% FP16 sub-grid underflow and 14.24% conservation violation behind a misleadingly low 0.0089 aggregate RMSE; store T - T_ref instead."
                self._send_json(200, {"choices": [{"message": {"content": reply}}]})
                return

            self._send_json(404, {"error": f"Unknown POST path {self.path}"})

    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state
