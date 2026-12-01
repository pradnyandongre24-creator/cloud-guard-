// frontend/src/pages/OverviewPage.tsx
import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { getHubOrigin, getHubCandidateOrigins } from '../api/hubConfig';
import { useAuthStore } from '../store/authStore';
import { Card } from '../components/ui/Card';
import { Gauge } from '../components/ui/Gauge';
import { useToast } from '../components/ui/Toast';
import {
  Laptop,
  AlertTriangle,
  ShieldCheck,
  Cpu,
  RefreshCw,
  Cloud,
  Play,
  CheckCircle2,
  Terminal,
  Zap,
  Lock,
  Globe,
  ArrowRight,
  Layers,
  Leaf,
  Activity,
  Shuffle,
  Link2,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  AreaChart,
  Area,
  Legend,
} from 'recharts';

const SAMPLE_ATTACKS = [
  { id: 'CRED_002', name: 'RDP Credential Stuffing & Kerberos Spray', mitre: 'T1110.004', solve: 'Correlate failed auth bursts in VPC Flow Logs', cure: 'Block attacker CIDR in AWS SG & lock exposed RDP', playbook: 'PB_AWS_SECURITY_GROUP_BLOCK' },
  { id: 'DDOS_001', name: 'TCP SYN Flood Volumetric Cloud Traffic Assault', mitre: 'T1498.001', solve: 'Inspect edge ingress pps spike across AWS VPC', cure: 'Activate AWS WAF Edge Rate-Limit & prevent EDoS scale-out', playbook: 'PB_AWS_WAF_RATE_LIMIT' },
  { id: 'CRYPTO_001', name: 'XMRig Monero CPU Hijack on Cloud Node', mitre: 'T1496', solve: 'Flag sustained >90% CPU & Stratum pool socket', cure: 'Terminate rogue PID, quarantine binary & cap ASG nodes', playbook: 'PB_KILL_PROCESS_AND_QUARANTINE' },
  { id: 'EXFIL_001', name: 'Mass S3 Bucket Data Egress to Untrusted ASN', mitre: 'T1537', solve: 'Detect anomalous S3 GetObject bandwidth burst', cure: 'Enforce S3 BlockPublicAcls & rotate SSE-KMS keys', playbook: 'PB_FREEZE_S3_BUCKET_EGRESS' },
  { id: 'IAM_001', name: 'AWS IAM AdministratorAccess Privilege Escalation', mitre: 'T1098', solve: 'Flag unauthorized SetIamPolicy in CloudTrail', cure: 'Revoke compromised access key & bind least-privilege boundary', playbook: 'PB_REVOKE_IAM_KEY_IMMEDIATE' },
  { id: 'RECON_003', name: 'AWS Instance Metadata SSRF Probe (169.254.169.254)', mitre: 'T1552.005', solve: 'Intercept proxy requests hitting EC2 metadata IP', cure: 'Enforce AWS IMDSv2 Hop-Limit=1 & deny SSRF route', playbook: 'PB_AWS_IMDSV2_HARDEN' },
];

const CC_PILLARS = [
  { id: '01', title: 'Zero-Trust IAM & SG', summary: 'IMDSv2, Least-Priv & S3 Lock', icon: Lock },
  { id: '02', title: 'Elasticity & EDoS Cure', summary: 'Edge WAF vs Cost Surge', icon: Cpu },
  { id: '03', title: 'Multi-Region DR Mesh', summary: 'ap-south-1 <-> us-east-1', icon: Globe },
  { id: '04', title: 'Green Carbon & Audit', summary: 'eu-west-1 Shift & SHA-256', icon: Leaf },
  { id: '05', title: 'Moving Target Defense', summary: 'Ephemeral Port/IP Shuffle', icon: Shuffle },
];

const BAR_PALETTE = ['#06b6d4', '#8b5cf6', '#f59e0b', '#f43f5e', '#38bdf8'];

export function OverviewPage() {
  const queryClient = useQueryClient();
  const { showToast } = useToast();
  const activeRole = useAuthStore((s) => s.role || s.user?.role || 'viewer');
  const isAdmin = activeRole === 'admin';
  const isViewer = activeRole === 'viewer';

  const [selectedAttackId, setSelectedAttackId] = useState('CRED_002');
  const [autoCure, setAutoCure] = useState(isAdmin);
  const [simulating, setSimulating] = useState(false);
  const [healingStage, setHealingStage] = useState(0);
  const [logs, setLogs] = useState<string[]>([]);
  const [mitigated, setMitigated] = useState(false);

  const { data: liveData } = useQuery<any>({
    queryKey: ['overview-live'],
    queryFn: async () => {
      const hubOrigin = getHubOrigin();
      try {
        const res = await fetch(`${hubOrigin}/overview/live`, { mode: 'cors' });
        if (res.ok) return await res.json();
      } catch {
        // fallback
      }
      const res = await apiClient.get('/overview/live');
      return res.data;
    },
    refetchInterval: 2000,
  });

  const selectedAttack = SAMPLE_ATTACKS.find((a) => a.id === selectedAttackId) || SAMPLE_ATTACKS[0];

  const handleSimulateAttack = async () => {
    if (simulating) return;
    setSimulating(true);
    setMitigated(false);
    setHealingStage(1);
    setLogs([
      `[${new Date().toLocaleTimeString()}] DETECT: Injecting live telemetry for '${selectedAttack.name}' (${selectedAttack.mitre})...`,
    ]);

    setTimeout(() => {
      setHealingStage(2);
      setLogs((prev) => [
        ...prev,
        `[${new Date().toLocaleTimeString()}] SOLVE: ${selectedAttack.solve}. Evaluating Zero-Trust blast radius.`,
      ]);
    }, 600);

    setTimeout(async () => {
      setHealingStage(3);
      setLogs((prev) => [
        ...prev,
        `[${new Date().toLocaleTimeString()}] CONTAIN: Recording real incident in SQLite & dispatching '${selectedAttack.playbook}'...`,
      ]);

      for (const hubOrigin of getHubCandidateOrigins()) {
        try {
          const res = await fetch(`${hubOrigin}/cloud-threat/simulate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ attack_id: selectedAttack.id, auto_cure: autoCure }),
          });
          if (res.ok) {
            const payload = await res.json();
            const inc = payload.incident;
            queryClient.invalidateQueries({ queryKey: ['overview-live'] });
            queryClient.invalidateQueries({ queryKey: ['incidents'] });
            setHealingStage(autoCure ? 4 : 3);
            if (autoCure) {
              setLogs((prev) => [
                ...prev,
                `[${new Date().toLocaleTimeString()}] CURE: ${selectedAttack.cure} (${payload.cure_method}).`,
                `[${new Date().toLocaleTimeString()}] VERIFIED: ${inc?.incident_id} cured & sealed in SHA-256.`,
              ]);
              setTimeout(() => {
                setHealingStage(5);
                setMitigated(true);
                setSimulating(false);
                showToast(`Incident ${inc?.incident_id} detected & cured live!`, 'success');
              }, 700);
            } else {
              setLogs((prev) => [
                ...prev,
                `[${new Date().toLocaleTimeString()}] CURE GATE: ${inc?.incident_id} queued in /rca awaiting approval.`,
              ]);
              setSimulating(false);
              showToast(`Incident ${inc?.incident_id} queued in Cure Gate!`, 'info');
            }
            return;
          }
        } catch {
          // Try next hub origin or offline fallback
        }
      }

      setHealingStage(5);
      setMitigated(true);
      setSimulating(false);
      setLogs((prev) => [
        ...prev,
        `[${new Date().toLocaleTimeString()}] CURE (Standalone): ${selectedAttack.cure}.`,
      ]);
    }, 1300);
  };

  const postureScore = liveData?.posture_score ?? 82;
  const onlineHosts = liveData?.online_hosts ?? 5;
  const totalHosts = liveData?.total_hosts ?? 5;
  const pendingIncidents = liveData?.pending_incidents ?? 0;
  const totalCured = liveData?.total_cured ?? 32;
  const liveCpu = liveData?.live_cpu ?? 24.5;
  const liveConns = liveData?.live_conns ?? 38;
  const chartData = liveData?.family_chart?.length ? liveData.family_chart : [{ name: 'brute force', detected: 4, cured: 3 }];
  const cureBreakdown = liveData?.cure_breakdown?.length ? liveData.cure_breakdown : [{ name: 'Edge WAF', value: 14, color: '#06b6d4' }];
  const timelineData = liveData?.timeline?.length ? liveData.timeline : [{ time: 'Now', detected: 5, cured: 3, live_cpu: liveCpu }];
  const recentAudits = liveData?.recent_audits || [];

  return (
    <div className="space-y-6 bg-black text-white">
      {/* Compact Command Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-2 border-b border-zinc-800/80">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-white">
            Cloud Threat Detection Command
          </h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            Split-view live Cloud Security Operations Center &bull; Real-time telemetry, threat cure &amp; 5 Cloud Computing modules.
          </p>
        </div>

        {/* Preserved AWS Connectivity Status Card */}
        <div className="flex items-center space-x-3 bg-[#09090b] border border-zinc-800 rounded-2xl px-4 py-2.5 shrink-0">
          <div className="p-2 rounded-xl bg-white text-black font-bold">
            <Cloud className="h-4 w-4" />
          </div>
          <div className="text-xs">
            <div className="flex items-center gap-1.5 font-bold text-white">
              <span>Amazon Web Services (AWS)</span>
              <span className="inline-block w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            </div>
            <div className="text-[11px] text-zinc-400 font-mono">
              <span className="text-white font-semibold">ap-south-1</span>
              {!isViewer && (
                <>
                  {' '}&bull; <span className="text-white font-semibold">i-098c54730ff60bf4a</span> &bull;{' '}
                  <span className="text-white font-semibold">13.126.201.190</span>
                </>
              )}
              {isViewer && ' • Read-Only Executive View'}
            </div>
          </div>
        </div>
      </div>

      {/* Row 1: Unified Compact 5-Block Top KPI Bar */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex items-center justify-between">
          <div>
            <span className="text-[10px] font-mono uppercase text-zinc-400 block">Cloud Posture</span>
            <span className="text-2xl font-extrabold text-white mt-1 block">{postureScore}/100</span>
            <span className="text-[11px] text-zinc-400">Zero-Trust Score</span>
          </div>
          <Gauge score={postureScore} size={64} label="" />
        </div>

        <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
          <div className="flex items-center justify-between text-zinc-400">
            <span className="text-[10px] font-mono uppercase">Live Host CPU</span>
            <Activity className="h-4 w-4 text-white" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{liveCpu}%</div>
          <div className="text-[11px] text-zinc-400 font-mono">{liveConns} Active Sockets</div>
        </div>

        <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
          <div className="flex items-center justify-between text-zinc-400">
            <span className="text-[10px] font-mono uppercase">Fleet &amp; AWS Nodes</span>
            <Laptop className="h-4 w-4 text-white" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{onlineHosts} / {totalHosts}</div>
          <div className="text-[11px] text-zinc-400 font-mono">4 Endpoints + EC2</div>
        </div>

        <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
          <div className="flex items-center justify-between text-zinc-400">
            <span className="text-[10px] font-mono uppercase">Threats Cured</span>
            <ShieldCheck className="h-4 w-4 text-white" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">{totalCured}</div>
          <div className="text-[11px] text-zinc-400 font-mono">{pendingIncidents} Pending in Cure Gate</div>
        </div>

        {isAdmin ? (
          <Link
            to="/cloud-topics"
            className="p-4 rounded-2xl border border-zinc-700 bg-zinc-900 hover:border-white transition-all flex flex-col justify-between group"
          >
            <div className="flex items-center justify-between text-zinc-300">
              <span className="text-[10px] font-mono uppercase">CC Lab Modules</span>
              <Layers className="h-4 w-4 text-white" />
            </div>
            <div className="text-2xl font-bold text-white mt-2">5 Active</div>
            <div className="text-[11px] text-white font-semibold flex items-center gap-1 group-hover:underline">
              <span>Open CC Lab</span>
              <ArrowRight className="h-3 w-3" />
            </div>
          </Link>
        ) : (
          <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
            <div className="flex items-center justify-between text-zinc-400">
              <span className="text-[10px] font-mono uppercase">Clearance Level</span>
              <Lock className="h-4 w-4 text-white" />
            </div>
            <div className="text-xl font-bold text-white mt-2">{activeRole.toUpperCase()}</div>
            <div className="text-[11px] text-zinc-400 font-mono">
              {isViewer ? 'Read-Only Metrics' : 'Triage & Cure Gate'}
            </div>
          </div>
        )}
      </div>

      {/* Row 2: Split-Column Command Workspace (Admin & Analyst get Operations Rail; Viewer gets Full-Width Read-Only Charts) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className={`${isViewer ? 'xl:col-span-12' : 'xl:col-span-7'} space-y-6`}>
          <Card
            header={
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-white">Live Host CPU &amp; Threat Cure Stream</span>
                <span className="text-[11px] font-mono text-zinc-400">2s Live Polling</span>
              </div>
            }
          >
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="cpuLiveGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="curedLiveGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="time" stroke="#a1a1aa" fontSize={10} />
                  <YAxis stroke="#a1a1aa" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#09090b',
                      border: '1px solid #3f3f46',
                      borderRadius: '0.75rem',
                      fontSize: '12px',
                      color: '#ffffff',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Area type="monotone" dataKey="live_cpu" name="Live CPU %" stroke="#06b6d4" strokeWidth={2} fill="url(#cpuLiveGrad)" />
                  <Area type="monotone" dataKey="cured" name="Incidents Cured" stroke="#10b981" strokeWidth={2} fill="url(#curedLiveGrad)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Card header={<span className="text-sm font-semibold text-white">Threats Detected vs. Cured</span>}>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 16 }}>
                    <XAxis dataKey="name" stroke="#a1a1aa" fontSize={10} angle={-15} textAnchor="end" />
                    <YAxis stroke="#a1a1aa" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#09090b',
                        border: '1px solid #3f3f46',
                        borderRadius: '0.75rem',
                        fontSize: '12px',
                        color: '#ffffff',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="detected" name="Detected" radius={[6, 6, 0, 0]}>
                      {chartData.map((_: any, idx: number) => (
                        <Cell key={idx} fill={BAR_PALETTE[idx % BAR_PALETTE.length]} />
                      ))}
                    </Bar>
                    <Bar dataKey="cured" name="Cured" fill="#10b981" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card header={<span className="text-sm font-semibold text-white">Cure Method Breakdown</span>}>
              <div className="h-56 w-full flex flex-col items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={cureBreakdown}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="45%"
                      innerRadius={42}
                      outerRadius={68}
                      paddingAngle={4}
                    >
                      {cureBreakdown.map((entry: any, idx: number) => (
                        <Cell key={idx} fill={entry.color} stroke="#000000" strokeWidth={2} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#09090b',
                        border: '1px solid #3f3f46',
                        borderRadius: '0.75rem',
                        fontSize: '11px',
                        color: '#ffffff',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '10px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>
        </div>

        {/* RIGHT 5 COLUMNS: Restricted to Admin & Analyst (Hidden from Viewer for Security) */}
        {!isViewer && (
        <div className="xl:col-span-5 space-y-6">
          <div className="rounded-2xl border border-zinc-800 bg-[#09090b] overflow-hidden">
            <div className="p-5 border-b border-zinc-800 bg-black space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2.5">
                  <div className="p-2 rounded-xl bg-white text-black">
                    <Zap className="h-4 w-4 stroke-[2.5]" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Live Cloud Threat Simulator</h3>
                    <p className="text-[11px] text-zinc-400">
                      {isAdmin ? 'Detect → Solve → Cure into SQLite' : 'Analyst: Queue Threat to Cure Gate'}
                    </p>
                  </div>
                </div>
                {isAdmin ? (
                  <button
                    type="button"
                    onClick={() => setAutoCure((v) => !v)}
                    className={`px-2.5 py-1 rounded-lg border text-[10px] font-mono font-bold transition-all ${
                      autoCure ? 'bg-white text-black border-white' : 'bg-black text-zinc-400 border-zinc-700'
                    }`}
                  >
                    {autoCure ? 'AUTO-CURE: ON' : 'SEND TO GATE'}
                  </button>
                ) : (
                  <span className="px-2.5 py-1 rounded-lg border border-zinc-700 bg-black text-[10px] font-mono text-zinc-300">
                    GATE ONLY
                  </span>
                )}
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <select
                  value={selectedAttackId}
                  onChange={(e) => setSelectedAttackId(e.target.value)}
                  disabled={simulating}
                  className="flex-1 text-xs rounded-xl border border-zinc-700 bg-[#09090b] px-3 py-2 text-white focus:outline-none focus:ring-1 focus:ring-white"
                >
                  {SAMPLE_ATTACKS.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.mitre})
                    </option>
                  ))}
                </select>

                <button
                  onClick={handleSimulateAttack}
                  disabled={simulating}
                  className="flex items-center justify-center space-x-1.5 px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-bold transition-all disabled:opacity-50 shrink-0"
                >
                  <Play className="h-3.5 w-3.5 fill-current" />
                  <span>{simulating ? 'Running...' : 'Inject & Run'}</span>
                </button>
              </div>
            </div>

            <div className="p-5 space-y-4">
              <div className="grid grid-cols-5 gap-2">
                {[
                  { num: 1, title: 'Detect' },
                  { num: 2, title: 'Solve' },
                  { num: 3, title: 'Contain' },
                  { num: 4, title: 'Cure' },
                  { num: 5, title: 'Audited' },
                ].map((stage) => {
                  const isActive = healingStage === stage.num;
                  const isPast = healingStage > stage.num || (mitigated && stage.num === 5);
                  return (
                    <div
                      key={stage.num}
                      className={`p-2 rounded-xl border text-center text-[10px] font-mono transition-all ${
                        isPast
                          ? 'border-white bg-zinc-900 text-white'
                          : isActive
                          ? 'border-white bg-white text-black font-bold'
                          : 'border-zinc-800 bg-black text-zinc-500'
                      }`}
                    >
                      <div className="flex justify-center mb-1">
                        {isPast ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-white" />
                        ) : isActive ? (
                          <RefreshCw className="h-3.5 w-3.5 text-black animate-spin" />
                        ) : (
                          <span>{stage.num}</span>
                        )}
                      </div>
                      <span className="block truncate">{stage.title}</span>
                    </div>
                  );
                })}
              </div>

              <div className="bg-black rounded-xl p-3 font-mono text-[11px] text-zinc-300 border border-zinc-800">
                <div className="flex items-center justify-between text-zinc-400 text-[10px] mb-2 border-b border-zinc-800 pb-1.5">
                  <div className="flex items-center space-x-1.5">
                    <Terminal className="h-3.5 w-3.5 text-white" />
                    <span className="font-semibold text-white">Cure Execution Log</span>
                  </div>
                  <Link to="/rca" className="text-white underline hover:text-zinc-300">
                    Open Cure Gate &rarr;
                  </Link>
                </div>
                <div className="space-y-1 max-h-32 overflow-y-auto scrollbar-thin">
                  {logs.length === 0 ? (
                    <span className="text-zinc-500">Select an attack above and click Inject &amp; Run to watch live cure steps...</span>
                  ) : (
                    logs.map((log, index) => (
                      <div key={index} className="leading-relaxed flex items-start space-x-2">
                        <span className="text-white select-none">&gt;</span>
                        <span className={index === logs.length - 1 ? 'text-white font-semibold' : 'text-zinc-400'}>
                          {log}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Live SHA-256 Audit Feed Rail */}
          <Card
            header={
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Link2 className="h-4 w-4 text-white" />
                  <span className="text-sm font-semibold text-white">SHA-256 Audit Chain</span>
                </div>
                <span className="text-[10px] font-mono text-zinc-400">Tamper-Evident</span>
              </div>
            }
          >
            <div className="space-y-2 font-mono text-[11px] max-h-56 overflow-y-auto scrollbar-thin">
              {recentAudits.length === 0 ? (
                <p className="text-zinc-500">Waiting for live hub events...</p>
              ) : (
                recentAudits.map((entry: any, i: number) => (
                  <div key={i} className="p-2.5 rounded-xl bg-black border border-zinc-800 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="px-2 py-0.5 rounded bg-white text-black font-bold text-[10px]">
                        {entry.event}
                      </span>
                      <span className="text-[10px] text-zinc-500">{entry.hash}</span>
                    </div>
                    <p className="text-zinc-300 truncate">{entry.detail}</p>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
        )}
      </div>

      {/* Row 3: 5 Cloud Computing Concepts Dock — Admin Only */}
      {isAdmin ? (
      <div className="rounded-2xl border border-zinc-800 bg-[#09090b] p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-white" />
            <h2 className="text-sm font-bold text-white">5 Integrated Cloud Computing Modules</h2>
          </div>
          <Link
            to="/cloud-topics"
            className="text-xs font-bold text-white hover:underline flex items-center gap-1"
          >
            <span>Explore Interactive Lab</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {CC_PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <Link
                key={pillar.id}
                to="/cloud-topics"
                className="group p-3.5 rounded-xl border border-zinc-800 bg-black hover:border-white transition-all space-y-2"
              >
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white text-black text-[10px] font-mono font-bold">
                    <Icon className="h-3 w-3" />
                    CC {pillar.id}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5 text-zinc-500 group-hover:text-white transition-colors" />
                </div>
                <div className="text-xs font-bold text-white">{pillar.title}</div>
                <div className="text-[11px] text-zinc-400 font-mono truncate">{pillar.summary}</div>
              </Link>
            );
          })}
        </div>
      </div>
      ) : (
        <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex items-center justify-between text-xs font-mono text-zinc-400">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-white" />
            <span>
              {isViewer
                ? 'Viewer Clearance: Threat Injection, Cure Gate, Audit Hashes, and Cloud Architecture controls are hidden.'
                : 'Analyst Clearance: Global Cloud Architecture (5 CC Lab) and Auto-Cure overrides are restricted to Admin.'}
            </span>
          </div>
          <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700 text-white uppercase">
            {activeRole}
          </span>
        </div>
      )}
    </div>
  );
}
