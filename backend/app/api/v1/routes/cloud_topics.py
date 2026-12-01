"""
backend/app/api/v1/routes/cloud_topics.py
Exposes the 3 high-level Cloud Computing (CC) Threat Detection modules:
1. Zero-Trust Cloud IAM & VPC Micro-Segmentation (CSPM)
2. Elastic Auto-Scaling & EDoS Threat Defense
3. Multi-Region Cloud Telemetry Mesh & Edge Offloading
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from core.cloud_topics_engine import cloud_topics_engine

router = APIRouter(prefix="/cloud-topics", tags=["cloud-topics"])


class CloudTopicActionRequest(BaseModel):
    action: str
    control_id: str | None = None
    mode: str | None = None
    burst_attack: str | None = None


@router.get("", summary="Get live Cloud Computing (CC) Threat Defense metrics")
async def get_cloud_topics() -> dict[str, Any]:
    return cloud_topics_engine.get_snapshot()


@router.post("/action", summary="Run Cloud Computing (CC) posture/elasticity/mesh action")
async def run_cloud_topic_action(req: CloudTopicActionRequest) -> dict[str, Any]:
    return cloud_topics_engine.apply_action(
        req.action,
        {
            "control_id": req.control_id,
            "mode": req.mode,
            "burst_attack": req.burst_attack,
        },
    )
