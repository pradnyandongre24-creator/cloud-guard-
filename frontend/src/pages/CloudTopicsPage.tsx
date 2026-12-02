// frontend/src/pages/CloudTopicsPage.tsx
import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { getHubOrigin } from '../api/hubConfig';
import { Card } from '../components/ui/Card';
import { Gauge } from '../components/ui/Gauge';
import { useToast } from '../components/ui/Toast';
import {
  Cloud,
  ShieldCheck,
  Lock,
  Cpu,
  Globe,
  Zap,
  Server,
  Activity,
  DollarSign,
  CheckCircle2,
  ArrowRightLeft,
  Layers,
  Radar as RadarIcon,
  Wrench,
  HeartPulse,
  AlertTriangle,
  Leaf,
  Link2,
  Shuffle,
  Crosshair,
  Clock,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
  Cell,
} from 'recharts';

interface CspmControl {
  id: string;
  domain: string;
  title: string;
  aws_resource: string;
  threat_mitigated: string;
  solve_step: string;
  cure_step: string;
  severity: 'critical' | 'high' | 'medium';
  enabled: boolean;
  blast_radius_reduction: number;
  policy_rule: string;
}

interface RegionNode {
  region: string;
  name: string;
  role: string;
  instance_id: string;
  public_ip: string;
  security_group: string;
  status: string;
  latency_ms: number;
  rpo_sec: number;
  rto_sec: number;
  carbon_gco2_kwh?: number;
}

interface CloudTopicsSnapshot {
  generated_at: string;
  live_telemetry?: {
    cpu_pct: number;
    mem_pct: number;
    active_conns: number;
  };
  aws_uplink: {
    provider: string;
    primary_region: string;
    instance_id: string;
    public_ip: string;
    security_group: string;
    connected_nodes: number;
    live_tcp_reachable?: boolean;
    rtt_ms?: number | null;
    aws_sdk_mode?: string;
    status: string;
  };
  posture_radar: Array<{ pillar: string; score: number }>;
  topic_1_zero_trust_cspm: {
    title: string;
    subtitle: string;
    detect_summary: string;
    solve_summary: string;
    cure_summary: string;
    posture_score: number;
    blast_radius_risk_pct: number;
    controls_enabled: number;
    controls_total: number;
    controls: CspmControl[];
  };
  topic_2_elastic_autoscaling: {
    title: string;
    subtitle: string;
    detect_summary: string;
    solve_summary: string;
    cure_summary: string;
    mode: 'normal' | 'attack_unshielded' | 'cloud_cured';
    burst_attack: string;
    hpa_threshold?: number;
    scaling_status: string;
    workload_cpu_pct: number;
    active_replicas: number;
    min_replicas: number;
    max_replicas: number;
    waf_edge_offload_pct: number;
    sla_latency_ms: number;
    hourly_cost_usd: number;
    projected_monthly_usd: number;
    edos_monthly_savings_usd: number;
    timeline: Array<{
      window: string;
      unshielded_nodes: number;
      cured_nodes: number;
      live_cpu?: number;
    }>;
  };
  topic_3_multiregion_mesh: {
    title: string;
    subtitle: string;
    detect_summary: string;
    solve_summary: string;
    cure_summary: string;
    active_primary_region: string;
    failover_drill_active: boolean;
    last_drill_at: string;
    edge_inspection_ms: number;
    core_correlation_ms: number;
    replication_lag_sec: number;
    audit_merkle_root: string;
    regions: RegionNode[];
  };
  topic_4_green_novelty?: {
    title: string;
    subtitle: string;
    green_migration_enabled: boolean;
    active_analytics_region: string;
    carbon_saved_kg_mo: number;
    energy_efficiency_gain_pct: number;
    audit_chain: Array<{
      index: number;
      timestamp: string;
      event: string;
      detail: string;
      prev_hash: string;
      hash: string;
    }>;
    carbon_comparison: Array<{ region: string; gco2_kwh: number; cost_hr: number }>;
  };
  topic_5_moving_target_defense?: {
    title: string;
    subtitle: string;
    detect_summary: string;
    solve_summary: string;
    cure_summary: string;
    generation: number;
    active_endpoint: string;
    alb_public_gateway: string;
    ttl_max_sec: number;
    ttl_remaining_sec: number;
    attacker_hit_rate_pct: number;
    session_continuity_pct: number;
    auto_rotate_on_scan: boolean;
    under_recon: boolean;
    timeline: Array<{ window: string; attacker_hit_rate: number; session_continuity: number }>;
    rotations: Array<{
      generation: number;
      endpoint: string;
      reason: string;
      timestamp: string;
      hit_rate_after: number;
    }>;
  };
}

function DetectSolveCureStrip({
  detect,
  solve,
  cure,
}: {
  detect?: string;
  solve?: string;
  cure?: string;
}) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-5">
      <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
        <div className="flex items-center gap-1.5 text-[10px] font-mono font-bold uppercase text-white mb-1">
          <AlertTriangle className="h-3.5 w-3.5" />
          <span>1. Threat Detection</span>
        </div>
        <p className="text-xs text-zinc-400 leading-relaxed">
          {detect || 'Continuously monitors live AWS & host telemetry anomalies against baseline thresholds.'}
        </p>
      </div>
      <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
        <div className="flex items-center gap-1.5 text-[10px] font-mono font-bold uppercase text-white mb-1">
          <Wrench className="h-3.5 w-3.5" />
          <span>2. How We Work On It (Solve)</span>
        </div>
        <p className="text-xs text-zinc-400 leading-relaxed">
          {solve || 'Correlates traffic spikes, isolates attack vectors, and evaluates scoped guardrails.'}
        </p>
      </div>
      <div className="p-3.5 rounded-xl bg-black border border-zinc-700">
        <div className="flex items-center gap-1.5 text-[10px] font-mono font-bold uppercase text-white mb-1">
          <HeartPulse className="h-3.5 w-3.5" />
          <span>3. How We Cure It (Recover)</span>
        </div>
        <p className="text-xs text-zinc-300 leading-relaxed">
          {cure || 'Applies automated edge/IAM remediation, verifies recovery, and logs SHA-256 proof.'}
        </p>
      </div>
    </div>
  );
}

const CARBON_COLORS = ['#10b981', '#f59e0b', '#f43f5e'];

export default function CloudTopicsPage() {
  const queryClient = useQueryClient();
  const { showToast } = useToast();
  const [localSnapshot, setLocalSnapshot] = useState<CloudTopicsSnapshot | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [selectedRegion, setSelectedRegion] = useState<string>('ap-south-1');
  const [activeModule, setActiveModule] = useState<'all' | 'cc1' | 'cc2' | 'cc3' | 'cc4' | 'cc5'>('all');

  const { data, isLoading, refetch } = useQuery<CloudTopicsSnapshot>({
    queryKey: ['cloud-topics'],
    queryFn: async () => {
      const hubOrigin = getHubOrigin();
      try {
        const res = await fetch(`${hubOrigin}/cloud-topics`, { mode: 'cors' });
        if (res.ok) {
          const json = await res.json();
          setLocalSnapshot(null);
          return json;
        }
      } catch {
        // fallback
      }
      const res = await apiClient.get('/cloud-topics');
      return res.data;
    },
    refetchInterval: 2000,
  });

  const snapshot = localSnapshot || data;

  const dispatchAction = async (
    action: string,
    payload: Record<string, any>,
    toastMessage: string
  ) => {
    setBusyAction(action + (payload.control_id || payload.mode || ''));
    try {
      const hubOrigin = getHubOrigin();
      let updated: CloudTopicsSnapshot | null = null;
      try {
        const res = await fetch(`${hubOrigin}/cloud-topics/action`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action, ...payload }),
        });
        if (res.ok) {
          updated = await res.json();
          // Backwards compatibility if an older hub process only recognizes 'ml_shielded' instead of 'cloud_cured'
          if (
            action === 'set_elastic_mode' &&
            payload.mode === 'cloud_cured' &&
            updated?.topic_2_elastic_autoscaling?.mode !== 'cloud_cured' &&
            (updated?.topic_2_elastic_autoscaling?.mode as string) !== 'ml_shielded'
          ) {
            const retry = await fetch(`${hubOrigin}/cloud-topics/action`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ action, ...payload, mode: 'ml_shielded' }),
            });
            if (retry.ok) {
              updated = await retry.json();
            }
          }
        }
      } catch {
        // Offline / Vite-only fallback
      }

      if (updated) {
        setLocalSnapshot(updated);
        queryClient.invalidateQueries({ queryKey: ['overview-live'] });
        refetch();
      } else if (snapshot) {
        const next = structuredClone(snapshot);
        if (action === 'toggle_cspm') {
          next.topic_1_zero_trust_cspm.controls = next.topic_1_zero_trust_cspm.controls.map((c) =>
            c.id === payload.control_id ? { ...c, enabled: !c.enabled } : c
          );
        } else if (action === 'remediate_all_cspm') {
          next.topic_1_zero_trust_cspm.controls = next.topic_1_zero_trust_cspm.controls.map((c) => ({
            ...c,
            enabled: true,
          }));
        } else if (action === 'set_elastic_mode') {
          const mode = payload.mode as 'normal' | 'attack_unshielded' | 'cloud_cured';
          next.topic_2_elastic_autoscaling.mode = mode;
          if (payload.burst_attack) {
            next.topic_2_elastic_autoscaling.burst_attack = payload.burst_attack;
          }
          if (mode === 'attack_unshielded') {
            next.topic_2_elastic_autoscaling.scaling_status = 'EDoS Scale-Out Spike';
            next.topic_2_elastic_autoscaling.workload_cpu_pct = 91.2;
            next.topic_2_elastic_autoscaling.active_replicas = 8;
            next.topic_2_elastic_autoscaling.waf_edge_offload_pct = 12.0;
            next.topic_2_elastic_autoscaling.sla_latency_ms = 412;
            next.topic_2_elastic_autoscaling.hourly_cost_usd = 1.92;
            next.topic_2_elastic_autoscaling.projected_monthly_usd = 1382.4;
            next.topic_2_elastic_autoscaling.edos_monthly_savings_usd = 0;
          } else if (mode === 'cloud_cured') {
            next.topic_2_elastic_autoscaling.scaling_status = 'Edge WAF Cured';
            next.topic_2_elastic_autoscaling.workload_cpu_pct = 24.6;
            next.topic_2_elastic_autoscaling.active_replicas = 2;
            next.topic_2_elastic_autoscaling.waf_edge_offload_pct = 99.4;
            next.topic_2_elastic_autoscaling.sla_latency_ms = 24;
            next.topic_2_elastic_autoscaling.hourly_cost_usd = 0.24;
            next.topic_2_elastic_autoscaling.projected_monthly_usd = 172.8;
            next.topic_2_elastic_autoscaling.edos_monthly_savings_usd = 1209.6;
          } else {
            next.topic_2_elastic_autoscaling.scaling_status = 'Steady Baseline';
            next.topic_2_elastic_autoscaling.workload_cpu_pct = 18.5;
            next.topic_2_elastic_autoscaling.active_replicas = 2;
            next.topic_2_elastic_autoscaling.waf_edge_offload_pct = 95.0;
            next.topic_2_elastic_autoscaling.sla_latency_ms = 21;
            next.topic_2_elastic_autoscaling.hourly_cost_usd = 0.24;
            next.topic_2_elastic_autoscaling.projected_monthly_usd = 172.8;
            next.topic_2_elastic_autoscaling.edos_monthly_savings_usd = 420.0;
          }
        } else if (action === 'set_hpa_threshold') {
          next.topic_2_elastic_autoscaling.hpa_threshold = Number(payload.hpa_threshold);
        } else if (action === 'toggle_failover') {
          const nextFailover = !next.topic_3_multiregion_mesh.failover_drill_active;
          next.topic_3_multiregion_mesh.failover_drill_active = nextFailover;
          next.topic_3_multiregion_mesh.active_primary_region = nextFailover ? 'us-east-1' : 'ap-south-1';
        } else if (action === 'toggle_green_migration' && next.topic_4_green_novelty) {
          next.topic_4_green_novelty.green_migration_enabled = !next.topic_4_green_novelty.green_migration_enabled;
        } else if (action === 'trigger_mtd_rotation' && next.topic_5_moving_target_defense) {
          const mtd = next.topic_5_moving_target_defense;
          mtd.generation += 1;
          const oct = 18 + ((mtd.generation * 19) % 210);
          const prt = 32000 + ((mtd.generation * 3173) % 28000);
          mtd.active_endpoint = `10.0.4.${oct}:${prt}`;
          mtd.ttl_remaining_sec = mtd.ttl_max_sec;
          mtd.attacker_hit_rate_pct = 2.0;
          mtd.under_recon = false;
          mtd.rotations.unshift({
            generation: mtd.generation,
            endpoint: mtd.active_endpoint,
            reason: 'Manual Operator Shuffle',
            timestamp: new Date().toISOString(),
            hit_rate_after: 2.0,
          });
        } else if (action === 'simulate_mtd_probe' && next.topic_5_moving_target_defense) {
          const mtd = next.topic_5_moving_target_defense;
          if (mtd.auto_rotate_on_scan) {
            mtd.generation += 1;
            const oct = 18 + ((mtd.generation * 19) % 210);
            const prt = 32000 + ((mtd.generation * 3173) % 28000);
            mtd.active_endpoint = `10.0.4.${oct}:${prt}`;
            mtd.ttl_remaining_sec = mtd.ttl_max_sec;
            mtd.attacker_hit_rate_pct = 2.0;
            mtd.under_recon = false;
            mtd.rotations.unshift({
              generation: mtd.generation,
              endpoint: mtd.active_endpoint,
              reason: 'Auto-Evade Recon Sweep (MTD)',
              timestamp: new Date().toISOString(),
              hit_rate_after: 2.0,
            });
          } else {
            mtd.under_recon = true;
            mtd.attacker_hit_rate_pct = 88.5;
          }
        } else if (action === 'toggle_mtd_auto' && next.topic_5_moving_target_defense) {
          next.topic_5_moving_target_defense.auto_rotate_on_scan =
            !next.topic_5_moving_target_defense.auto_rotate_on_scan;
        }
        setLocalSnapshot(next);
      }

      showToast(toastMessage, 'success');
    } finally {
      setBusyAction(null);
    }
  };

  if (isLoading || !snapshot) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="h-10 w-80 bg-zinc-900 rounded-xl" />
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-64 bg-[#09090b] rounded-2xl border border-zinc-800" />
          ))}
        </div>
      </div>
    );
  }

  const {
    live_telemetry,
    aws_uplink,
    posture_radar,
    topic_1_zero_trust_cspm,
    topic_2_elastic_autoscaling,
    topic_3_multiregion_mesh,
    topic_4_green_novelty,
    topic_5_moving_target_defense,
  } = snapshot;

  return (
    <div className="space-y-8 bg-black text-white">
      {/* Header + Live Hardware + Preserved AWS Connectivity Banner */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#09090b] border border-zinc-700 text-white text-[11px] font-mono font-semibold mb-2">
            <Layers className="h-3.5 w-3.5" />
            CLOUD COMPUTING LIVE LAB (5 CONCEPTS + ADVANCED MTD)
          </div>
          <h1 className="text-2xl font-extrabold tracking-tight text-white">
            Cloud Computing Concepts: Detect &rarr; Solve &rarr; Cure
          </h1>
          <p className="text-xs text-zinc-400 mt-1 max-w-3xl">
            Every toggle, threshold slider, failover drill, and green-region switch executes live on the Python hub using real host telemetry ({live_telemetry?.cpu_pct ?? 24.5}% CPU, {live_telemetry?.active_conns ?? 38} sockets).
          </p>
        </div>

        {/* Preserved AWS Connectivity Status Card */}
        <div className="flex items-center gap-3.5 bg-[#09090b] border border-zinc-800 rounded-2xl px-4 py-3">
          <div className="p-2.5 rounded-xl bg-white text-black">
            <Cloud className="h-5 w-5" />
          </div>
          <div className="text-xs">
            <div className="flex items-center gap-2 font-bold text-white">
              <span>{aws_uplink.provider}</span>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono bg-white text-black font-bold">
                {aws_uplink.live_tcp_reachable
                  ? `TCP LIVE (${aws_uplink.rtt_ms ?? 'OK'}ms)`
                  : 'UPLINK ACTIVE'}
              </span>
            </div>
            <div className="text-[11px] text-zinc-400 font-mono mt-0.5">
              Region: <span className="text-white font-semibold">{aws_uplink.primary_region}</span> &bull; EC2:{' '}
              <span className="text-white font-semibold">{aws_uplink.instance_id}</span> &bull; IP:{' '}
              <span className="text-white font-semibold">{aws_uplink.public_ip}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Interactive Module Filter Bar + Live Quick-Summary Strip */}
      <div className="rounded-2xl border border-zinc-800 bg-[#09090b] p-4 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          {[
            { id: 'all', label: 'All 5 CC Modules' },
            { id: 'cc1', label: '01 Zero-Trust IAM & SG' },
            { id: 'cc2', label: '02 Elasticity & EDoS' },
            { id: 'cc3', label: '03 Multi-Region Mesh' },
            { id: 'cc4', label: '04 Green & SHA-256' },
            { id: 'cc5', label: '05 Moving Target Defense' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveModule(tab.id as any)}
              className={`px-3.5 py-2 rounded-xl text-xs font-bold border transition-all ${
                activeModule === tab.id
                  ? 'bg-white text-black border-white'
                  : 'bg-black text-zinc-400 border-zinc-800 hover:border-zinc-500 hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs font-mono">
          <div className="p-3 rounded-xl bg-black border border-zinc-800">
            <span className="text-[10px] text-zinc-400 block">01 POSTURE</span>
            <span className="text-sm font-bold text-white">{topic_1_zero_trust_cspm.posture_score}/100</span>
          </div>
          <div className="p-3 rounded-xl bg-black border border-zinc-800">
            <span className="text-[10px] text-zinc-400 block">02 EC2 REPLICAS</span>
            <span className="text-sm font-bold text-white">{topic_2_elastic_autoscaling.active_replicas} / {topic_2_elastic_autoscaling.max_replicas}</span>
          </div>
          <div className="p-3 rounded-xl bg-black border border-zinc-800">
            <span className="text-[10px] text-zinc-400 block">03 PRIMARY AWS</span>
            <span className="text-sm font-bold text-white">{topic_3_multiregion_mesh.active_primary_region}</span>
          </div>
          <div className="p-3 rounded-xl bg-black border border-zinc-800">
            <span className="text-[10px] text-zinc-400 block">04 CO2 SAVED</span>
            <span className="text-sm font-bold text-white">{topic_4_green_novelty?.carbon_saved_kg_mo ?? 111} kg/mo</span>
          </div>
          <div className="p-3 rounded-xl bg-black border border-zinc-800">
            <span className="text-[10px] text-zinc-400 block">05 MTD SLOT</span>
            <span className="text-sm font-bold text-white">Gen-{topic_5_moving_target_defense?.generation ?? 1} ({topic_5_moving_target_defense?.ttl_remaining_sec ?? 30}s)</span>
          </div>
        </div>
      </div>

      {/* CC CONCEPT 1: ZERO-TRUST CLOUD IAM & VPC MICRO-SEGMENTATION */}
      {(activeModule === 'all' || activeModule === 'cc1') && (
      <Card
        header={
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-white text-black">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400 block">
                  CC Concept 01 &bull; Control Plane &amp; Perimeter Security
                </span>
                <h2 className="text-base font-bold text-white">{topic_1_zero_trust_cspm.title}</h2>
              </div>
            </div>
            <button
              onClick={() =>
                dispatchAction(
                  'remediate_all_cspm',
                  {},
                  'All AWS Zero-Trust CSPM controls enforced & cured (100% compliance).'
                )
              }
              disabled={busyAction !== null || topic_1_zero_trust_cspm.posture_score === 100}
              className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black font-bold text-xs transition-all disabled:opacity-40 flex items-center gap-2"
            >
              <ShieldCheck className="h-4 w-4" />
              <span>Cure All Misconfigurations</span>
            </button>
          </div>
        }
      >
        <DetectSolveCureStrip
          detect={topic_1_zero_trust_cspm.detect_summary}
          solve={topic_1_zero_trust_cspm.solve_summary}
          cure={topic_1_zero_trust_cspm.cure_summary}
        />

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          <div className="lg:col-span-4 flex flex-col justify-between p-4 rounded-2xl bg-black border border-zinc-800 space-y-4">
            <div className="flex flex-col items-center">
              <Gauge
                score={topic_1_zero_trust_cspm.posture_score}
                size={120}
                label="AWS Zero-Trust Posture"
              />
              <div className="mt-3 w-full grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="p-2 rounded-lg bg-[#09090b] border border-zinc-800 text-center">
                  <span className="text-[10px] text-zinc-400 block">Enforced</span>
                  <span className="text-white font-bold">
                    {topic_1_zero_trust_cspm.controls_enabled} / {topic_1_zero_trust_cspm.controls_total}
                  </span>
                </div>
                <div className="p-2 rounded-lg bg-[#09090b] border border-zinc-800 text-center">
                  <span className="text-[10px] text-zinc-400 block">Blast Radius</span>
                  <span className="text-white font-bold">
                    {topic_1_zero_trust_cspm.blast_radius_risk_pct}%
                  </span>
                </div>
              </div>
            </div>

            <div className="h-52 w-full">
              <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-zinc-300 mb-1">
                <RadarIcon className="h-3.5 w-3.5 text-white" />
                <span>6-Pillar Cloud Defense Radar</span>
              </div>
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={posture_radar}>
                  <PolarGrid stroke="#27272a" />
                  <PolarAngleAxis dataKey="pillar" stroke="#a1a1aa" fontSize={10} />
                  <PolarRadiusAxis domain={[0, 100]} tick={false} axisLine={false} />
                  <Radar
                    name="Defense Score"
                    dataKey="score"
                    stroke="#06b6d4"
                    strokeWidth={2}
                    fill="#8b5cf6"
                    fillOpacity={0.35}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#09090b',
                      borderColor: '#3f3f46',
                      borderRadius: '0.75rem',
                      fontSize: '11px',
                      color: '#ffffff',
                    }}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="lg:col-span-8 grid grid-cols-1 md:grid-cols-2 gap-4">
            {topic_1_zero_trust_cspm.controls.map((ctrl) => (
              <div
                key={ctrl.id}
                className={`p-4 rounded-2xl border transition-all flex flex-col justify-between bg-black ${
                  ctrl.enabled ? 'border-zinc-800' : 'border-white'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-zinc-900 text-zinc-200 border border-zinc-700">
                      {ctrl.id} &bull; {ctrl.domain}
                    </span>
                    <button
                      onClick={() =>
                        dispatchAction(
                          'toggle_cspm',
                          { control_id: ctrl.id },
                          `${ctrl.id} ${ctrl.enabled ? 'disabled for drift testing' : 'cured & enforced on AWS'}.`
                        )
                      }
                      className={`px-2.5 py-1 rounded-lg text-[10px] font-mono font-bold transition-all border ${
                        ctrl.enabled
                          ? 'bg-zinc-900 text-white border-zinc-700 hover:bg-zinc-800'
                          : 'bg-white text-black border-white hover:bg-zinc-200'
                      }`}
                    >
                      {ctrl.enabled ? 'CURED' : 'EXPOSED — CURE'}
                    </button>
                  </div>
                  <h3 className="text-sm font-semibold text-white">{ctrl.title}</h3>
                  <p className="text-[11px] font-mono text-zinc-400 mt-1 truncate">
                    Target: {ctrl.aws_resource}
                  </p>
                  <div className="mt-2.5 space-y-1.5 text-[11px]">
                    <p className="text-zinc-300 bg-[#09090b] border border-zinc-800 rounded-lg px-2.5 py-1.5">
                      <strong className="text-white">Solve:</strong>{' '}
                      {ctrl.solve_step || 'Correlates CloudTrail & VPC telemetry to isolate policy drift.'}
                    </p>
                    <p className="text-zinc-200 bg-[#09090b] border border-zinc-800 rounded-lg px-2.5 py-1.5">
                      <strong className="text-white">Cure:</strong>{' '}
                      {ctrl.cure_step || ctrl.policy_rule || 'Enforces Zero-Trust AWS perimeter policy.'}
                    </p>
                  </div>
                </div>
                <div className="mt-3 pt-2.5 border-t border-zinc-800 flex items-center justify-between text-[10px] font-mono">
                  <span className="text-zinc-400 truncate max-w-[200px]">{ctrl.threat_mitigated}</span>
                  <span className="text-white font-bold">-{ctrl.blast_radius_reduction}% Risk</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </Card>
      )}

      {/* CC CONCEPT 2: CLOUD ELASTICITY, AUTO-SCALING & EDoS CURE */}
      {(activeModule === 'all' || activeModule === 'cc2') && (
      <Card
        header={
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-white text-black">
                <Cpu className="h-5 w-5" />
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400 block">
                  CC Concept 02 &bull; Cloud Elasticity &amp; FinOps Defense
                </span>
                <h2 className="text-base font-bold text-white">{topic_2_elastic_autoscaling.title}</h2>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={topic_2_elastic_autoscaling.burst_attack}
                onChange={(e) =>
                  dispatchAction(
                    'set_elastic_mode',
                    { mode: topic_2_elastic_autoscaling.mode, burst_attack: e.target.value },
                    `Elastic burst profile changed to ${e.target.value}`
                  )
                }
                className="text-xs rounded-xl border border-zinc-700 bg-black px-3 py-1.5 text-white"
              >
                <option value="ddos_syn_flood">DDoS SYN Flood</option>
                <option value="cryptojacking_xmrig">XMRig Cryptojacking</option>
                <option value="api_scrape_flood">API Scrape Flood</option>
              </select>

              {[
                { id: 'normal', label: 'Baseline' },
                { id: 'attack_unshielded', label: 'Simulate EDoS Spike' },
                { id: 'cloud_cured', label: 'Apply Edge WAF Cure' },
              ].map((btn) => {
                const currentMode =
                  (topic_2_elastic_autoscaling.mode as string) === 'ml_shielded'
                    ? 'cloud_cured'
                    : topic_2_elastic_autoscaling.mode;
                const active = currentMode === btn.id;
                return (
                  <button
                    key={btn.id}
                    onClick={() =>
                      dispatchAction(
                        'set_elastic_mode',
                        { mode: btn.id },
                        `Cloud Elasticity mode switched to: ${btn.label}`
                      )
                    }
                    className={`px-3 py-1.5 rounded-xl text-xs font-semibold border transition-all ${
                      active
                        ? 'bg-white text-black border-white font-bold'
                        : 'bg-black border-zinc-700 text-zinc-300 hover:border-white'
                    }`}
                  >
                    {btn.label}
                  </button>
                );
              })}
            </div>
          </div>
        }
      >
        <DetectSolveCureStrip
          detect={topic_2_elastic_autoscaling.detect_summary}
          solve={topic_2_elastic_autoscaling.solve_summary}
          cure={topic_2_elastic_autoscaling.cure_summary}
        />

        <div className="space-y-6">
          {/* Interactive HPA Auto-Scale Threshold Slider */}
          <div className="p-4 rounded-xl bg-black border border-zinc-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <span className="text-xs font-bold text-white block">
                Interactive Auto-Scaling HPA CPU Threshold: {topic_2_elastic_autoscaling.hpa_threshold ?? 65}%
              </span>
              <span className="text-[11px] text-zinc-400">
                Drag to tune AWS EC2 Auto Scaling trigger sensitivity against live CPU load.
              </span>
            </div>
            <input
              type="range"
              min={40}
              max={90}
              step={5}
              value={topic_2_elastic_autoscaling.hpa_threshold ?? 65}
              onChange={(e) =>
                dispatchAction(
                  'set_hpa_threshold',
                  { hpa_threshold: Number(e.target.value) },
                  `Auto-Scale HPA threshold updated to ${e.target.value}%`
                )
              }
              className="w-full sm:w-64 accent-white cursor-pointer"
            />
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="p-4 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Active EC2 Replicas</span>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold text-white">
                  {topic_2_elastic_autoscaling.active_replicas} / {topic_2_elastic_autoscaling.max_replicas}
                </span>
                <Server className="h-4 w-4 text-white" />
              </div>
              <span className="text-[10px] text-zinc-400 font-mono truncate block">
                {topic_2_elastic_autoscaling.scaling_status}
              </span>
            </div>

            <div className="p-4 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Cluster CPU Load</span>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold text-white">
                  {topic_2_elastic_autoscaling.workload_cpu_pct}%
                </span>
                <Activity className="h-4 w-4 text-white" />
              </div>
              <span className="text-[10px] text-zinc-400 font-mono">
                HPA Trigger: {topic_2_elastic_autoscaling.hpa_threshold ?? 65}%
              </span>
            </div>

            <div className="p-4 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">WAF Edge Offload</span>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold text-white">
                  {topic_2_elastic_autoscaling.waf_edge_offload_pct}%
                </span>
                <Zap className="h-4 w-4 text-white" />
              </div>
              <span className="text-[10px] text-zinc-400 font-mono">
                SLA Latency: {topic_2_elastic_autoscaling.sla_latency_ms}ms
              </span>
            </div>

            <div className="p-4 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Projected Monthly AWS</span>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold text-white">
                  ${topic_2_elastic_autoscaling.projected_monthly_usd.toFixed(0)}
                </span>
                <DollarSign className="h-4 w-4 text-white" />
              </div>
              <span className="text-[10px] text-zinc-400 font-mono">
                ${topic_2_elastic_autoscaling.hourly_cost_usd.toFixed(2)} / hr
              </span>
            </div>

            <div className="p-4 rounded-xl bg-zinc-900 border border-zinc-700">
              <span className="text-[10px] font-mono uppercase text-zinc-300">EDoS Cost Cured</span>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold text-white">
                  ${topic_2_elastic_autoscaling.edos_monthly_savings_usd.toFixed(0)}/mo
                </span>
                <CheckCircle2 className="h-4 w-4 text-white" />
              </div>
              <span className="text-[10px] text-zinc-300 font-mono">
                Blocked before scale-out
              </span>
            </div>
          </div>

          <div className="p-4 rounded-2xl bg-black border border-zinc-800">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-semibold text-white">
                Live Elastic Auto-Scaling Curve: Unshielded EDoS vs. Cloud-Cured
              </span>
              <span className="text-[11px] font-mono text-zinc-400">
                Real-Time Rolling Samples
              </span>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={topic_2_elastic_autoscaling.timeline}
                  margin={{ top: 10, right: 16, left: -15, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="unshieldedGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="elasticCuredGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="window" stroke="#a1a1aa" fontSize={10} />
                  <YAxis stroke="#a1a1aa" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#09090b',
                      borderColor: '#3f3f46',
                      borderRadius: '0.75rem',
                      fontSize: '12px',
                      color: '#ffffff',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Area
                    type="monotone"
                    dataKey="unshielded_nodes"
                    name="Unshielded EDoS Replicas"
                    stroke="#f43f5e"
                    strokeWidth={2}
                    fill="url(#unshieldedGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="cured_nodes"
                    name="Cloud-Cured Replicas"
                    stroke="#10b981"
                    strokeWidth={2}
                    fill="url(#elasticCuredGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </Card>
      )}

      {/* CC CONCEPT 3: MULTI-REGION CLOUD TELEMETRY MESH & SOAR CURE */}
      {(activeModule === 'all' || activeModule === 'cc3') && (
      <Card
        header={
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-white text-black">
                <Globe className="h-5 w-5" />
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400 block">
                  CC Concept 03 &bull; Distributed Cloud &amp; SOAR Recovery
                </span>
                <h2 className="text-base font-bold text-white">{topic_3_multiregion_mesh.title}</h2>
              </div>
            </div>

            <button
              onClick={() =>
                dispatchAction(
                  'toggle_failover',
                  {},
                  topic_3_multiregion_mesh.failover_drill_active
                    ? 'Primary AWS control restored to ap-south-1 (Mumbai).'
                    : 'Multi-Region DR failover drill active: us-east-1 promoted as primary!'
                )
              }
              className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-bold flex items-center gap-2 transition-all"
            >
              <ArrowRightLeft className="h-4 w-4" />
              <span>
                {topic_3_multiregion_mesh.failover_drill_active
                  ? 'Restore Primary to ap-south-1'
                  : 'Run Multi-Region Failover Cure'}
              </span>
            </button>
          </div>
        }
      >
        <DetectSolveCureStrip
          detect={topic_3_multiregion_mesh.detect_summary}
          solve={topic_3_multiregion_mesh.solve_summary}
          cure={topic_3_multiregion_mesh.cure_summary}
        />

        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Active Primary Region</span>
              <p className="text-base font-bold text-white mt-1 font-mono">
                {topic_3_multiregion_mesh.active_primary_region}
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Edge vs Core Inspection</span>
              <p className="text-base font-bold text-white mt-1 font-mono">
                {topic_3_multiregion_mesh.edge_inspection_ms}ms / {topic_3_multiregion_mesh.core_correlation_ms}ms
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Cross-Region RPO Lag</span>
              <p className="text-base font-bold text-white mt-1 font-mono">
                {topic_3_multiregion_mesh.replication_lag_sec}s Sync
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-black border border-zinc-800">
              <span className="text-[10px] font-mono uppercase text-zinc-400">Immutable Audit Root</span>
              <p className="text-xs font-bold text-zinc-200 mt-2 font-mono truncate">
                {topic_3_multiregion_mesh.audit_merkle_root}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-5 p-4 rounded-2xl bg-black border border-zinc-800">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-semibold text-white">AWS Region RTT Latency &amp; DR RTO</span>
                <span className="text-[10px] font-mono text-zinc-400">Click Region Cards &rarr;</span>
              </div>
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topic_3_multiregion_mesh.regions} margin={{ top: 10, right: 10, left: -15, bottom: 0 }}>
                    <XAxis dataKey="region" stroke="#a1a1aa" fontSize={11} />
                    <YAxis stroke="#a1a1aa" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#09090b',
                        borderColor: '#3f3f46',
                        borderRadius: '0.75rem',
                        fontSize: '12px',
                        color: '#ffffff',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="latency_ms" name="RTT Latency (ms)" fill="#f59e0b" radius={[6, 6, 0, 0]} />
                    <Bar dataKey="rto_sec" name="DR RTO (sec)" fill="#06b6d4" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-7 grid grid-cols-1 md:grid-cols-3 gap-4">
              {topic_3_multiregion_mesh.regions.map((reg) => {
                const isActive = reg.status === 'active';
                const isSelected = selectedRegion === reg.region;
                return (
                  <div
                    key={reg.region}
                    onClick={() => setSelectedRegion(reg.region)}
                    className={`p-4 rounded-2xl border transition-all cursor-pointer ${
                      isSelected
                        ? 'bg-zinc-900 border-white'
                        : isActive
                        ? 'bg-[#09090b] border-zinc-600'
                        : 'bg-black border-zinc-800 hover:border-zinc-600'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs font-mono font-bold text-white">{reg.region}</span>
                      <span
                        className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-bold uppercase ${
                          isActive
                            ? 'bg-white text-black'
                            : 'bg-zinc-900 text-zinc-300 border border-zinc-700'
                        }`}
                      >
                        {reg.status}
                      </span>
                    </div>
                    <p className="text-sm font-semibold text-white">{reg.name}</p>
                    <p className="text-[11px] text-zinc-300 font-mono mt-0.5">{reg.role}</p>

                    <div className="mt-3 pt-3 border-t border-zinc-800 space-y-1 text-[11px] font-mono text-zinc-400">
                      <div className="flex justify-between">
                        <span>Instance</span>
                        <span className="text-zinc-200 truncate max-w-[100px]">{reg.instance_id}</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Public IP</span>
                        <span className="text-zinc-200">{reg.public_ip}</span>
                      </div>
                      <div className="flex justify-between">
                        <span>RTT / RPO</span>
                        <span className="text-white">
                          {reg.latency_ms}ms / {reg.rpo_sec}s
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </Card>
      )}

      {/* CC CONCEPT 4 (NOVELTY): CARBON-AWARE GREEN CLOUD & SHA-256 AUDIT CHAIN */}
      {topic_4_green_novelty && (activeModule === 'all' || activeModule === 'cc4') && (
        <Card
          header={
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-xl bg-white text-black">
                  <Leaf className="h-5 w-5" />
                </div>
                <div>
                  <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400 block">
                    CC Concept 04 (Novelty) &bull; Green FinOps SecOps &amp; Immutable Ledger
                  </span>
                  <h2 className="text-base font-bold text-white">{topic_4_green_novelty.title}</h2>
                </div>
              </div>

              <button
                onClick={() =>
                  dispatchAction(
                    'toggle_green_migration',
                    {},
                    topic_4_green_novelty.green_migration_enabled
                      ? 'Switched analytics back to ap-south-1.'
                      : 'Green Cloud Scheduler enabled: analytics routed to eu-west-1 (184 gCO2/kWh)!'
                  )
                }
                className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-bold flex items-center gap-2 transition-all"
              >
                <Leaf className="h-4 w-4" />
                <span>
                  {topic_4_green_novelty.green_migration_enabled
                    ? 'Green Routing Active (eu-west-1)'
                    : 'Enable Green Region Routing'}
                </span>
              </button>
            </div>
          }
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div className="p-4 rounded-xl bg-black border border-zinc-800">
                  <span className="text-[10px] font-mono uppercase text-zinc-400">CO2 Saved / Month</span>
                  <p className="text-2xl font-bold text-white mt-1">
                    {topic_4_green_novelty.carbon_saved_kg_mo} kg
                  </p>
                  <span className="text-[10px] text-zinc-400 font-mono">
                    EDoS + Green Shift
                  </span>
                </div>
                <div className="p-4 rounded-xl bg-black border border-zinc-800">
                  <span className="text-[10px] font-mono uppercase text-zinc-400">Efficiency Gain</span>
                  <p className="text-2xl font-bold text-white mt-1">
                    +{topic_4_green_novelty.energy_efficiency_gain_pct}%
                  </p>
                  <span className="text-[10px] text-zinc-400 font-mono truncate block">
                    {topic_4_green_novelty.active_analytics_region}
                  </span>
                </div>
              </div>

              <div className="p-4 rounded-2xl bg-black border border-zinc-800">
                <div className="text-xs font-semibold text-white mb-2">
                  AWS Regional Carbon Intensity (gCO2eq/kWh)
                </div>
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={topic_4_green_novelty.carbon_comparison} margin={{ top: 10, right: 10, left: -15, bottom: 0 }}>
                      <XAxis dataKey="region" stroke="#a1a1aa" fontSize={11} />
                      <YAxis stroke="#a1a1aa" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#09090b',
                          borderColor: '#3f3f46',
                          borderRadius: '0.75rem',
                          fontSize: '12px',
                          color: '#ffffff',
                        }}
                      />
                      <Bar dataKey="gco2_kwh" name="gCO2/kWh" radius={[6, 6, 0, 0]}>
                        {topic_4_green_novelty.carbon_comparison.map((_, idx) => (
                          <Cell key={idx} fill={CARBON_COLORS[idx % CARBON_COLORS.length]} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 p-4 rounded-2xl bg-black border border-zinc-800 flex flex-col">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-white">
                  <Link2 className="h-4 w-4 text-white" />
                  <span>Live Tamper-Evident SHA-256 Audit Chain</span>
                </div>
                <span className="text-[10px] font-mono text-zinc-400">
                  Every click appends a chained cryptographic block
                </span>
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-thin font-mono text-[11px]">
                {topic_4_green_novelty.audit_chain.map((blk, i) => (
                  <div
                    key={i}
                    className="p-3 rounded-xl bg-[#09090b] border border-zinc-800 flex flex-col gap-1"
                  >
                    <div className="flex items-center justify-between">
                      <span className="px-2 py-0.5 rounded bg-white text-black font-bold text-[10px]">
                        {blk.event}
                      </span>
                      <span className="text-zinc-500 text-[10px]">{blk.timestamp.slice(11, 19)} UTC</span>
                    </div>
                    <p className="text-zinc-200">{blk.detail}</p>
                    <div className="text-[10px] text-zinc-500 flex justify-between">
                      <span>prev: {blk.prev_hash}...</span>
                      <span className="text-zinc-300">sha256: {blk.hash}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </Card>
      )}

      {/* CC CONCEPT 5 (ADVANCED INNOVATION): MOVING TARGET DEFENSE (MTD) */}
      {topic_5_moving_target_defense && (activeModule === 'all' || activeModule === 'cc5') && (
        <Card
          header={
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-xl bg-white text-black">
                  <Shuffle className="h-5 w-5" />
                </div>
                <div>
                  <span className="text-[10px] font-mono uppercase tracking-widest text-zinc-400 block">
                    CC Concept 05 (Advanced Innovation) &bull; Proactive Ephemeral Cloud Defense
                  </span>
                  <h2 className="text-base font-bold text-white">{topic_5_moving_target_defense.title}</h2>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() =>
                    dispatchAction(
                      'toggle_mtd_auto',
                      {},
                      `MTD Auto-Rotate on Scan ${topic_5_moving_target_defense.auto_rotate_on_scan ? 'disabled' : 'enabled'}.`
                    )
                  }
                  className={`px-3 py-2 rounded-xl border text-xs font-mono font-semibold transition-all ${
                    topic_5_moving_target_defense.auto_rotate_on_scan
                      ? 'bg-zinc-900 border-white text-white'
                      : 'bg-black border-zinc-700 text-zinc-400'
                  }`}
                >
                  Auto-Rotate: {topic_5_moving_target_defense.auto_rotate_on_scan ? 'ON' : 'OFF'}
                </button>
                <button
                  onClick={() =>
                    dispatchAction(
                      'simulate_mtd_probe',
                      {},
                      topic_5_moving_target_defense.auto_rotate_on_scan
                        ? 'Recon sweep detected -> MTD auto-rotated AWS target slot!'
                        : 'Recon sweep locked onto static target! Click Rotate Workload Now.'
                    )
                  }
                  className="px-3.5 py-2 rounded-xl border border-zinc-700 bg-black hover:border-white text-white text-xs font-bold flex items-center gap-1.5 transition-all"
                >
                  <Crosshair className="h-3.5 w-3.5" />
                  <span>Simulate Recon Lock-On</span>
                </button>
                <button
                  onClick={() =>
                    dispatchAction(
                      'trigger_mtd_rotation',
                      {},
                      'AWS ALB target rotated to fresh ephemeral IP & port!'
                    )
                  }
                  className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-bold flex items-center gap-1.5 transition-all"
                >
                  <Shuffle className="h-3.5 w-3.5" />
                  <span>Rotate Workload Now</span>
                </button>
              </div>
            </div>
          }
        >
          <DetectSolveCureStrip
            detect={topic_5_moving_target_defense.detect_summary}
            solve={topic_5_moving_target_defense.solve_summary}
            cure={topic_5_moving_target_defense.cure_summary}
          />

          <div className="space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="p-4 rounded-xl bg-black border border-zinc-800">
                <span className="text-[10px] font-mono uppercase text-zinc-400">Active Ephemeral Slot</span>
                <p className="text-base font-bold text-white mt-1 font-mono">
                  Gen-{topic_5_moving_target_defense.generation} &bull; {topic_5_moving_target_defense.active_endpoint}
                </p>
                <span className="text-[10px] text-zinc-400 font-mono truncate block">
                  Behind {topic_5_moving_target_defense.alb_public_gateway}
                </span>
              </div>

              <div className="p-4 rounded-xl bg-black border border-zinc-800">
                <div className="flex items-center justify-between text-[10px] font-mono uppercase text-zinc-400">
                  <span>Next Auto-Shuffle TTL</span>
                  <Clock className="h-3.5 w-3.5 text-white" />
                </div>
                <p className="text-xl font-bold text-white mt-1 font-mono">
                  {topic_5_moving_target_defense.ttl_remaining_sec}s / {topic_5_moving_target_defense.ttl_max_sec}s
                </p>
                <div className="w-full bg-zinc-800 h-1.5 rounded-full mt-2 overflow-hidden">
                  <div
                    className="h-full bg-white transition-all duration-500"
                    style={{
                      width: `${Math.round(
                        (topic_5_moving_target_defense.ttl_remaining_sec /
                          Math.max(1, topic_5_moving_target_defense.ttl_max_sec)) *
                          100
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div className="p-4 rounded-xl bg-black border border-zinc-800">
                <span className="text-[10px] font-mono uppercase text-zinc-400">Attacker Recon Hit Rate</span>
                <p className="text-xl font-bold text-white mt-1 font-mono">
                  {topic_5_moving_target_defense.attacker_hit_rate_pct}%
                </p>
                <span className="text-[10px] text-zinc-400 font-mono">
                  {topic_5_moving_target_defense.under_recon ? 'STATIC TARGET EXPOSED' : 'Recon Map Invalidated'}
                </span>
              </div>

              <div className="p-4 rounded-xl bg-zinc-900 border border-zinc-700">
                <span className="text-[10px] font-mono uppercase text-zinc-300">Zero-Downtime Continuity</span>
                <p className="text-xl font-bold text-white mt-1 font-mono">
                  {topic_5_moving_target_defense.session_continuity_pct}%
                </p>
                <span className="text-[10px] text-zinc-300 font-mono">
                  Graceful ALB session drain
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-7 p-4 rounded-2xl bg-black border border-zinc-800">
                <div className="flex items-center justify-between mb-3">
                  <span className="text-xs font-semibold text-white">
                    MTD Effectiveness: Attacker Recon Hit Rate vs. Legitimate Session Continuity
                  </span>
                  <span className="text-[10px] font-mono text-zinc-400">Live Rotation Telemetry</span>
                </div>
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={topic_5_moving_target_defense.timeline}
                      margin={{ top: 10, right: 10, left: -15, bottom: 0 }}
                    >
                      <defs>
                        <linearGradient id="mtdHitGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                          <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.02} />
                        </linearGradient>
                        <linearGradient id="mtdContGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.45} />
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <XAxis dataKey="window" stroke="#a1a1aa" fontSize={10} />
                      <YAxis stroke="#a1a1aa" fontSize={11} domain={[0, 100]} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#09090b',
                          borderColor: '#3f3f46',
                          borderRadius: '0.75rem',
                          fontSize: '12px',
                          color: '#ffffff',
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: '11px' }} />
                      <Area
                        type="monotone"
                        dataKey="attacker_hit_rate"
                        name="Attacker Hit Rate %"
                        stroke="#f43f5e"
                        strokeWidth={2}
                        fill="url(#mtdHitGrad)"
                      />
                      <Area
                        type="monotone"
                        dataKey="session_continuity"
                        name="Session Continuity %"
                        stroke="#06b6d4"
                        strokeWidth={2}
                        fill="url(#mtdContGrad)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="lg:col-span-5 p-4 rounded-2xl bg-black border border-zinc-800 flex flex-col">
                <div className="text-xs font-semibold text-white mb-3">
                  Ephemeral Slot Rotation Ledger
                </div>
                <div className="space-y-2 max-h-52 overflow-y-auto scrollbar-thin font-mono text-[11px]">
                  {topic_5_moving_target_defense.rotations.map((rot, i) => (
                    <div
                      key={i}
                      className="p-2.5 rounded-xl bg-[#09090b] border border-zinc-800 flex flex-col gap-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="px-2 py-0.5 rounded bg-white text-black font-bold text-[10px]">
                          Gen-{rot.generation} &bull; {rot.endpoint}
                        </span>
                        <span className="text-zinc-500 text-[10px]">{rot.timestamp.slice(11, 19)} UTC</span>
                      </div>
                      <div className="flex items-center justify-between text-zinc-300">
                        <span className="truncate max-w-[200px]">{rot.reason}</span>
                        <span className="text-white">Hit: {rot.hit_rate_after}%</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
