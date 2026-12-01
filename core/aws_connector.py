"""
core/aws_connector.py
Real AWS Connectivity & Optional Read-Only Boto3 Inspector for CloudGuard.
1. Performs a live TCP reachability & RTT latency probe to the AWS EC2 gateway (13.126.201.190:8001).
2. If boto3 and AWS credentials/IAM role are configured, runs read-only EC2/SG posture checks.
   Otherwise safely reports live TCP uplink + dry-run CSPM mode without crashing.
"""
from __future__ import annotations

import os
import socket
import time
from typing import Any

AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1")
AWS_INSTANCE_ID = os.environ.get("AWS_INSTANCE_ID", "i-098c54730ff60bf4a")
AWS_PUBLIC_IP = os.environ.get("AWS_PUBLIC_IP", "13.126.201.190")
AWS_PORT = int(os.environ.get("AWS_HUB_PORT", "8001"))
AWS_SECURITY_GROUP = os.environ.get("AWS_SECURITY_GROUP", "adaptivecloud-sg")


def probe_aws_uplink(timeout_sec: float = 1.2) -> dict[str, Any]:
    """Measure live TCP reachability & RTT latency to the AWS EC2 public endpoint."""
    reachable = False
    rtt_ms: float | None = None
    start = time.perf_counter()
    try:
        with socket.create_connection((AWS_PUBLIC_IP, AWS_PORT), timeout=timeout_sec):
            rtt_ms = round((time.perf_counter() - start) * 1000.0, 1)
            reachable = True
    except OSError:
        reachable = False

    sdk_mode = "live_tcp_uplink + dry_run_cspm"
    boto_details: dict[str, Any] = {}
    try:
        import boto3  # type: ignore

        ec2 = boto3.client("ec2", region_name=AWS_REGION)
        resp = ec2.describe_instances(InstanceIds=[AWS_INSTANCE_ID])
        reservations = resp.get("Reservations", [])
        if reservations and reservations[0].get("Instances"):
            inst = reservations[0]["Instances"][0]
            imdsv2 = inst.get("MetadataOptions", {}).get("HttpTokens", "optional")
            state = inst.get("State", {}).get("Name", "unknown")
            sdk_mode = "live_boto3_readonly + tcp_uplink"
            boto_details = {
                "ec2_state": state,
                "imdsv2_http_tokens": imdsv2,
                "vpc_id": inst.get("VpcId"),
            }
    except Exception:
        # No boto3 or AWS credentials on local machine — keep safe live TCP mode
        pass

    return {
        "provider": "Amazon Web Services (AWS)",
        "primary_region": AWS_REGION,
        "instance_id": AWS_INSTANCE_ID,
        "public_ip": AWS_PUBLIC_IP,
        "port": AWS_PORT,
        "security_group": AWS_SECURITY_GROUP,
        "live_tcp_reachable": reachable,
        "rtt_ms": rtt_ms,
        "aws_sdk_mode": sdk_mode,
        "boto3_live": boto_details,
        "status": "connected" if reachable else "standby_uplink",
    }
