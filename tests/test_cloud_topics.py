"""
tests/test_cloud_topics.py
Unit tests for CloudGuard Cloud Computing (CC) Engine, AWS Playbooks, and Incident Re-Open Gate.
Verifies:
1. CC1: Zero-Trust Cloud IAM & VPC Micro-Segmentation toggles & 100% cure.
2. CC2: Elastic Auto-Scaling, EDoS spike vs. Edge WAF cure, and HPA threshold bounds.
3. CC3: Multi-Region AWS DR Failover Drill (ap-south-1 <-> us-east-1).
4. CC4 (Novelty): Carbon-Aware Green Scheduler & tamper-evident SHA-256 audit chain linking.
5. CC5 (Advanced Innovation): Moving Target Defense (MTD) TTL countdown & recon-evasion rotation.
6. AWS Playbooks & IncidentStore.reopen_incident().
"""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from core.cloud_topics_engine import CloudTopicsEngine
from core.healing_playbooks import get_playbook
from core.incident_store import IncidentStore


class TestCloudTopicsEngine(unittest.TestCase):

    def setUp(self) -> None:
        self.engine = CloudTopicsEngine()

    def test_cspm_toggle_and_cure_all(self) -> None:
        snap0 = self.engine.get_snapshot()
        self.assertLess(snap0["topic_1_zero_trust_cspm"]["posture_score"], 100)

        snap1 = self.engine.apply_action("remediate_all_cspm")
        self.assertEqual(snap1["topic_1_zero_trust_cspm"]["posture_score"], 100)
        self.assertEqual(snap1["topic_1_zero_trust_cspm"]["controls_enabled"], 4)

        snap2 = self.engine.apply_action("toggle_cspm", {"control_id": "CSPM-S3-04"})
        self.assertEqual(snap2["topic_1_zero_trust_cspm"]["controls_enabled"], 3)

    def test_elastic_edos_and_hpa_threshold(self) -> None:
        snap_edos = self.engine.apply_action("set_elastic_mode", {"mode": "attack_unshielded", "burst_attack": "cryptojacking_xmrig"})
        self.assertGreaterEqual(snap_edos["topic_2_elastic_autoscaling"]["active_replicas"], 5)
        self.assertEqual(snap_edos["topic_2_elastic_autoscaling"]["edos_monthly_savings_usd"], 0.0)

        snap_cured = self.engine.apply_action("set_elastic_mode", {"mode": "cloud_cured"})
        self.assertLessEqual(snap_cured["topic_2_elastic_autoscaling"]["active_replicas"], 3)
        self.assertGreater(snap_cured["topic_2_elastic_autoscaling"]["edos_monthly_savings_usd"], 0.0)

        snap_hpa = self.engine.apply_action("set_hpa_threshold", {"hpa_threshold": 55})
        self.assertEqual(snap_hpa["topic_2_elastic_autoscaling"]["hpa_threshold"], 55)

    def test_multiregion_dr_failover_and_green_audit_chain(self) -> None:
        snap_dr = self.engine.apply_action("toggle_failover")
        self.assertEqual(snap_dr["topic_3_multiregion_mesh"]["active_primary_region"], "us-east-1")
        self.assertTrue(snap_dr["topic_3_multiregion_mesh"]["failover_drill_active"])

        snap_green = self.engine.apply_action("toggle_green_migration")
        self.assertFalse(snap_green["topic_4_green_novelty"]["green_migration_enabled"])

        chain = snap_green["topic_4_green_novelty"]["audit_chain"]
        self.assertGreaterEqual(len(chain), 3)
        # Verify newest block links to previous block's hash prefix
        self.assertEqual(chain[0]["prev_hash"], chain[1]["hash"][:10])

    def test_moving_target_defense_rotation_and_ttl(self) -> None:
        snap0 = self.engine.get_snapshot()
        gen0 = snap0["topic_5_moving_target_defense"]["generation"]
        ep0 = snap0["topic_5_moving_target_defense"]["active_endpoint"]

        # Recon probe with auto_rotate_on_scan=True must rotate generation & endpoint
        snap1 = self.engine.apply_action("simulate_mtd_probe")
        mtd1 = snap1["topic_5_moving_target_defense"]
        self.assertEqual(mtd1["generation"], gen0 + 1)
        self.assertNotEqual(mtd1["active_endpoint"], ep0)
        self.assertLessEqual(mtd1["attacker_hit_rate_pct"], 5.0)

        # TTL expiration must also rotate automatically
        for _ in range(16):
            self.engine.record_telemetry_tick(live_cpu=25.0, live_conns=30, detected_total=5, cured_total=3)
        snap2 = self.engine.get_snapshot()
        self.assertGreater(snap2["topic_5_moving_target_defense"]["generation"], mtd1["generation"])

    def test_aws_playbooks_and_incident_reopen(self) -> None:
        pb = get_playbook("ACT_AWS_WAF_RATE_LIMIT")
        self.assertIsNotNone(pb)
        res = pb.execute(target_host="AWS-EC2-SOUTH-01", params={"target_cidr": "198.51.100.0/24"}, dry_run=True)
        self.assertIn("aws wafv2", res["command"])

        with tempfile.TemporaryDirectory() as tmp:
            store = IncidentStore(Path(tmp) / "inc.db")
            store.save_incident({
                "incident_id": "inc-reopen-1",
                "source": "live",
                "host_id": "AWS-EC2-SOUTH-01",
                "features": {"cpu": 80, "ram": 60, "failed_logins": 0, "inbound_traffic": 90000, "active_connections": 300},
                "tier1_family": "ddos",
                "tier1_confidence": 0.98,
                "status": "awaiting_approval",
                "created_epoch": time.time(),
            })
            store.reject_action("inc-reopen-1", decided_by="Tester")
            reopened = store.reopen_incident("inc-reopen-1", decided_by="Tester")
            self.assertEqual(reopened["status"], "awaiting_approval")


if __name__ == "__main__":
    unittest.main()
