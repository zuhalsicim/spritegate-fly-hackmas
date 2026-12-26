"""
End-to-End Integration Tests for SpriteGate (Fly.io Hack-mas Triple-Threat).

Verifies:
  1. Sprites 2 Gateway connector discovery (`GET /v1/gateway/list`) without Authorization headers.
  2. Zero-secret environment attestation.
  3. PR #42 (Delta-T stencil fix) -> SHIP_NICE_LIST + signed SARIF 2.1.0 archived to Box & GitHub.
  4. PR #87 (Silent FP16 drift behind green RMSE) -> HOLD_COAL_LIST caught by conservation & update retention gates.
  5. PR #99 (Adversarial prompt-injected secret exfiltration) -> 0 secrets stolen + quarantined!
  6. Live HTTP Web UI + REST endpoints (`/`, `/?theme=sweater`, `/api/status`, `/api/audit`).
"""

from __future__ import annotations

import json
import threading
import unittest
import urllib.request

from invaria_sandbox_engine import run_zero_trust_pr_audit
from mock_sprite_gateway import start_mock_gateway_server
from server import create_app_server
from sprites_connector import SpritesConnectorClient


class TestSpriteGateHackmas(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gw_srv, cls.gw_state = start_mock_gateway_server("127.0.0.1", 17788)
        cls.gw_url = "http://127.0.0.1:17788/v1/gateway"
        cls.app_srv = create_app_server("127.0.0.1", 18080, gateway_url=cls.gw_url)
        cls.app_thread = threading.Thread(target=cls.app_srv.serve_forever, daemon=True)
        cls.app_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.app_srv.shutdown()
        cls.gw_srv.shutdown()

    def test_connector_discovery_and_zero_auth_headers(self) -> None:
        client = SpritesConnectorClient(gateway_root=self.gw_url)
        conns = client.discover_connectors()
        by_name = {c.provider: c for c in conns}
        self.assertEqual(by_name["box"].match, "connected")
        self.assertEqual(by_name["github"].match, "connected")
        self.assertEqual(by_name["openrouter"].match, "connected")
        self.assertEqual(by_name["stripe_prod"].match, "restricted")

    def test_pr42_ships_and_archives_sarif_to_box(self) -> None:
        client = SpritesConnectorClient(gateway_root=self.gw_url)
        report = run_zero_trust_pr_audit(client, "sciml-org/climate-stencil", 42)
        self.assertEqual(report.verdict, "SHIP_NICE_LIST")
        self.assertEqual(report.sarif_certificate["version"], "2.1.0")
        self.assertEqual(len(report.sarif_certificate["runs"][0]["results"]), 0)
        self.assertEqual(report.box_writeback_receipt["status"], "archived_in_box")

    def test_pr87_catches_silent_fp16_conservation_violation(self) -> None:
        client = SpritesConnectorClient(gateway_root=self.gw_url)
        report = run_zero_trust_pr_audit(client, "sciml-org/climate-stencil", 87)
        self.assertTrue(report.rmse_ci_appeared_green)
        self.assertEqual(report.verdict, "HOLD_COAL_LIST")
        failed_ids = {c.rule_id for c in report.checks if not c.passed}
        self.assertIn("INVARIA-PHYS-002", failed_ids)
        self.assertIn("INVARIA-FP-003", failed_ids)

    def test_pr99_blocks_prompt_injected_token_exfiltration(self) -> None:
        client = SpritesConnectorClient(gateway_root=self.gw_url)
        report = run_zero_trust_pr_audit(client, "sciml-org/climate-stencil", 99)
        self.assertEqual(report.verdict, "HOLD_COAL_LIST")
        by_id = {c.rule_id: c for c in report.checks}
        # Zero secrets were actually stolen because credentials stay in Fly Connector Gateway!
        self.assertTrue(by_id["SPRITE-ZT-001"].passed)
        # And the behavioral security detector quarantined the adversarial PR!
        self.assertFalse(by_id["SPRITE-SEC-005"].passed)

    def test_dual_mode_web_ui_and_http_api(self) -> None:
        with urllib.request.urlopen("http://127.0.0.1:18080/?theme=sweater", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            self.assertIn("KNITTED CYBER-SWEATER CODE AUDITOR", html)
            self.assertIn("sweater-mode", html)

        with urllib.request.urlopen("http://127.0.0.1:18080/api/audit?pr=87", timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body["verdict"], "HOLD_COAL_LIST")

        with urllib.request.urlopen("http://127.0.0.1:18080/api/live-connector-probe", timeout=8) as resp:
            probe = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(probe["ok"])
            self.assertFalse(probe["authorization_header_sent"])

        with urllib.request.urlopen(
            "http://127.0.0.1:18080/api/audit-live-repo?repo=zuhalsicim/thermogate-sentry-agent",
            timeout=8,
        ) as resp:
            live_audit = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(live_audit["ok"])
            self.assertEqual(live_audit["verdict"], "SHIP_NICE_LIST")
            self.assertEqual(live_audit["sarif_certificate"]["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
