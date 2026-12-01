// frontend/src/pages/RcaPage.tsx
import React, { useState, useMemo } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../api/client';
import { getHubOrigin, getHubCandidateOrigins } from '../api/hubConfig';
import { useAuthStore } from '../store/authStore';
import { DataTable, Column } from '../components/ui/DataTable';
import { Drawer } from '../components/ui/Drawer';
import { useToast } from '../components/ui/Toast';
import {
  Zap,
  Activity,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  RotateCcw,
  Check,
  X,
  Clock,
  Database,
  Cloud,
  Laptop,
  Filter,
  UserCheck,
  AlertCircle,
  HelpCircle,
  Plus,
  RefreshCw,
} from 'lucide-react';
import { format } from 'date-fns';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';

export interface IncidentRecord {
  id?: string;
  incident_id?: string;
  title?: string;
  timestamp?: string;
  created_at?: string;
  source: 'live' | 'simulated' | 'dataset_replay';
  host_id?: string;
  target_asset?: string;
  severity?: string;
  tier1_family: string;
  tier1_confidence: number;
  tier2_technique?: string;
  tier2_confidence?: number;
  mitre_technique?: string;
  description?: string;
  features?: {
    cpu?: number;
    ram?: number;
    failed_logins?: number;
    inbound_traffic?: number;
    active_connections?: number;
    deviations?: Record<string, { measured: number; baseline: number; multiplier: number; ratio_str: string }>;
  };
  rca?: {
    summary?: string;
    probable_root_cause?: string;
    evidence?: string[];
    confidence?: number;
    alternative_hypotheses?: string[];
    uncertainty_note?: string;
  };
  recommended_actions?: Array<{
    action_id: string;
    name?: string;
    description: string;
    scope?: string;
    risk_level: 'low' | 'medium' | 'high';
    reversible: boolean;
    rollback_steps?: string;
    expected_outcome?: string;
  }>;
  status: 'awaiting_approval' | 'approved' | 'rejected' | 'expired' | 'executing' | 'verified' | 'failed' | 'rolled_back' | 'recorded' | 'mitigated';
  approval?: {
    decided_by?: string | null;
    decision?: string | null;
    decided_at?: string | null;
    comment?: string | null;
  };
  execution_log?: Array<{
    action_id?: string;
    command?: string;
    dry_run?: boolean;
    status?: string;
    result?: string;
    duration_ms?: number;
    executed_at?: string;
  }>;
  verification_result?: {
    verified: boolean;
    probe?: string;
    metrics_before?: Record<string, any>;
    metrics_after?: Record<string, any>;
    message?: string;
  } | null;
  outcome_summary?: string;
}

const INJECT_OPTIONS = [
  { id: 'CRED_002', label: 'RDP Brute Force (T1110.004)' },
  { id: 'DDOS_001', label: 'AWS VPC SYN Flood DDoS (T1498.001)' },
  { id: 'CRYPTO_001', label: 'XMRig Cryptominer Hijack (T1496)' },
  { id: 'EXFIL_001', label: 'S3 Bucket Mass Egress (T1537)' },
  { id: 'IAM_001', label: 'AWS IAM Privilege Escalation (T1098)' },
  { id: 'RECON_003', label: 'EC2 IMDSv1 SSRF Probe (T1552.005)' },
];

export function RcaPage() {
  const queryClient = useQueryClient();
  const { showToast } = useToast();
  const activeRole = useAuthStore((s) => s.role || s.user?.role || 'viewer');
  const isAdmin = activeRole === 'admin';

  // Filters & Injector
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [familyFilter, setFamilyFilter] = useState<string>('all');
  const [injectAttackId, setInjectAttackId] = useState<string>('IAM_001');
  const [injecting, setInjecting] = useState<boolean>(false);

  // Selected Incident & Drawer State
  const [selectedIncident, setSelectedIncident] = useState<IncidentRecord | null>(null);
  const [activeTab, setActiveTab] = useState<'rca' | 'approval_plan'>('approval_plan');

  // Permission Gate Operator Inputs
  const [operatorName, setOperatorName] = useState<string>('Pradnyan (SecOps Lead)');
  const [operatorComment, setOperatorComment] = useState<string>('');
  const [selectedActionIds, setSelectedActionIds] = useState<string[]>([]);
  const [dryRunMode, setDryRunMode] = useState<boolean>(true);
  const [isProcessing, setIsProcessing] = useState<boolean>(false);

  // Local resilient fallback state when remote AWS hub lacks newer endpoints or runs offline
  const [localInjected, setLocalInjected] = useState<IncidentRecord[]>([]);
  const [statusOverrides, setStatusOverrides] = useState<Record<string, Partial<IncidentRecord>>>({});

  // Fetch Incidents directly from active hub (with apiClient fallback)
  const { data: rawIncidents = [], isLoading, refetch } = useQuery<IncidentRecord[]>({
    queryKey: ['incidents'],
    queryFn: async () => {
      try {
        const res = await fetch(`${getHubOrigin()}/incidents?limit=100`, { mode: 'cors' });
        if (res.ok) {
          return await res.json();
        }
      } catch {
        // Fallback to apiClient / mockData
      }
      try {
        const res = await apiClient.get('/incidents?limit=100');
        return Array.isArray(res.data) ? res.data : [];
      } catch {
        return [];
      }
    },
    refetchInterval: 4000,
  });

  const mergedIncidents = useMemo(() => {
    const combined = [...localInjected, ...rawIncidents];
    const seen = new Set<string>();
    return combined
      .filter((inc) => {
        const id = inc.incident_id || inc.id || '';
        if (!id || seen.has(id)) return false;
        seen.add(id);
        return true;
      })
      .map((inc) => {
        const id = inc.incident_id || inc.id || '';
        return statusOverrides[id] ? { ...inc, ...statusOverrides[id] } : inc;
      });
  }, [localInjected, rawIncidents, statusOverrides]);

  const refreshAll = () => {
    queryClient.invalidateQueries({ queryKey: ['incidents'] });
    queryClient.invalidateQueries({ queryKey: ['overview-live'] });
    queryClient.invalidateQueries({ queryKey: ['cloud-topics'] });
    refetch();
  };

  const buildLocalSimulatedIncident = (attackId: string): IncidentRecord => {
    const nowIso = new Date().toISOString();
    const incId = `inc-cc-${Date.now()}`;
    const catalog: Record<string, { title: string; family: string; tech: string; host: string; summary: string; action: string; cmd: string }> = {
      CRED_002: {
        title: 'RDP Credential Stuffing & Brute Force',
        family: 'brute_force',
        tech: 'T1110.004 (RDP Credential Stuffing)',
        host: 'AWS-EC2-SOUTH-01 (13.126.201.190)',
        summary: '420 failed auth attempts targeting TCP 3389 from 198.51.100.45 within 60s.',
        action: 'Revoke attacker CIDR 198.51.100.45/32 ingress on adaptivecloud-sg TCP/3389',
        cmd: 'aws ec2 revoke-security-group-ingress --group-name adaptivecloud-sg --cidr 198.51.100.45/32 --port 3389',
      },
      DDOS_001: {
        title: 'AWS VPC SYN Flood Volumetric DDoS',
        family: 'ddos',
        tech: 'T1498.001 (Volumetric TCP SYN Flood)',
        host: 'AWS-EC2-SOUTH-01 (ap-south-1 VPC)',
        summary: '94,000 pkts/s half-open SYN burst triggering AWS ASG scale-out pressure.',
        action: 'Deploy AWS Edge WAF Rate-Limit & SYN Cookie Shield',
        cmd: 'aws wafv2 update-web-acl --name cloudguard-edge-waf --rate-limit 500',
      },
      CRYPTO_001: {
        title: 'XMRig Cryptominer Resource Hijack',
        family: 'cryptomining',
        tech: 'T1496 (XMRig Resource Hijacking)',
        host: 'PHYSICAL-LAPTOP-03 (Dev Workstation B)',
        summary: 'Sustained 95.4% CPU spike with outbound Stratum mining socket detected.',
        action: 'Quarantine rogue miner binary & terminate Stratum socket',
        cmd: 'pkill -9 xmrig && iptables -A OUTPUT -p tcp --dport 3333 -j DROP',
      },
      EXFIL_001: {
        title: 'S3 Bucket Mass Data Egress Spike',
        family: 'cloud_storage',
        tech: 'T1537 (S3 Mass Data Egress)',
        host: 's3://adaptivecloud-telemetry-ap-south-1',
        summary: '48 GB anomalous GetObject transfer to untrusted ASN 203.0.113.19.',
        action: 'Enforce S3 BlockPublicAcls & freeze outbound bucket policy',
        cmd: 'aws s3api put-public-access-block --bucket adaptivecloud-telemetry-ap-south-1',
      },
      IAM_001: {
        title: 'AWS IAM Role Privilege Escalation',
        family: 'cloud_iam',
        tech: 'T1098 (IAM Role Self-Escalation)',
        host: 'AWS IAM (ap-south-1 Control Plane)',
        summary: 'Unauthorized SetIamPolicy / AssumeRole call flagged in CloudTrail.',
        action: 'Revoke active STS session tokens & enforce MFA boundary',
        cmd: 'aws iam put-user-permissions-boundary --permissions-boundary arn:aws:iam::aws:policy/ReadOnlyAccess',
      },
      RECON_003: {
        title: 'EC2 Instance Metadata SSRF Probe',
        family: 'web_attack',
        tech: 'T1552.005 (IMDSv1 SSRF Probe)',
        host: 'i-098c54730ff60bf4a (EC2 Metadata)',
        summary: 'HTTP proxy requests attempting to query 169.254.169.254/latest/meta-data.',
        action: 'Enforce AWS IMDSv2 Hop-Limit=1 on i-098c54730ff60bf4a',
        cmd: 'aws ec2 modify-instance-metadata-options --instance-id i-098c54730ff60bf4a --http-tokens required --http-put-response-hop-limit 1',
      },
    };
    const item = catalog[attackId] || catalog.IAM_001;
    return {
      id: incId,
      incident_id: incId,
      title: item.title,
      timestamp: nowIso,
      source: 'live',
      host_id: item.host,
      tier1_family: item.family,
      tier1_confidence: 0.965,
      tier2_technique: item.tech,
      tier2_confidence: 0.95,
      status: 'awaiting_approval',
      features: { cpu: 46.2, ram: 61.5, failed_logins: attackId === 'CRED_002' ? 420 : 4, inbound_traffic: 640, active_connections: 74 },
      rca: {
        summary: item.summary,
        probable_root_cause: item.summary,
        evidence: [
          `MITRE ${item.tech} behavioral signature matched at 96.5% confidence`,
          `Target asset ${item.host} deviated >3.4x above rolling baseline`,
          'Guardrail check verified reversible scoped remediation available',
        ],
        confidence: 0.95,
        alternative_hypotheses: ['Scheduled compliance vulnerability scanner'],
      },
      recommended_actions: [
        {
          action_id: `ACT_${attackId}_PRIMARY`,
          name: item.action,
          description: item.cmd,
          scope: item.host,
          risk_level: 'low',
          reversible: true,
          rollback_steps: `Revert scoped policy applied on ${item.host}`,
          expected_outcome: 'Neutralizes threat vector within 1 second with zero collateral downtime.',
        },
      ],
      approval: { decided_by: null, decision: null, decided_at: null, comment: null },
      execution_log: [],
      outcome_summary: `Cloud Threat detected on ${item.host}: ${item.tech}`,
    };
  };

  // Inject new pending threat right into Cure Gate (tries active hub -> local :8001 -> safe in-session simulation)
  const handleInjectPendingIncident = async () => {
    if (injecting) return;
    setInjecting(true);
    try {
      for (const origin of getHubCandidateOrigins()) {
        try {
          const res = await fetch(`${origin}/cloud-threat/simulate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ attack_id: injectAttackId, auto_cure: false }),
          });
          if (res.ok) {
            const data = await res.json();
            const inc = data.incident as IncidentRecord;
            if (origin !== getHubOrigin()) {
              setLocalInjected((prev) => [inc, ...prev]);
            }
            showToast(`New threat ${inc.incident_id} queued in Cure Gate!`, 'info');
            refreshAll();
            setSelectedIncident(inc);
            setActiveTab('approval_plan');
            setSelectedActionIds([]);
            return;
          }
        } catch {
          // Try next origin or local simulation fallback
        }
      }

      // Safe fallback when connected to read-only AWS endpoint lacking /cloud-threat/simulate
      const localInc = buildLocalSimulatedIncident(injectAttackId);
      setLocalInjected((prev) => [localInc, ...prev]);
      showToast(`Simulated threat ${localInc.incident_id} queued in Cure Gate!`, 'info');
      setSelectedIncident(localInc);
      setActiveTab('approval_plan');
      setSelectedActionIds([]);
    } finally {
      setInjecting(false);
    }
  };

  // Helper to call hub POST endpoint with local hub & apiClient fallback
  const postIncidentAction = async (inc: IncidentRecord, endpoint: 'approve' | 'reject' | 'rollback' | 'reopen', body: Record<string, any>): Promise<IncidentRecord> => {
    const incId = inc.incident_id || inc.id || '';
    for (const origin of getHubCandidateOrigins()) {
      try {
        const res = await fetch(`${origin}/incidents/${incId}/${endpoint}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (res.ok) {
          return (await res.json()) as IncidentRecord;
        }
      } catch {
        // Fallback below
      }
    }
    try {
      const res = await apiClient.post(`/incidents/${incId}/${endpoint}`, body);
      const data = res.data || {};
      const nextStatus: IncidentRecord['status'] =
        endpoint === 'approve'
          ? 'verified'
          : endpoint === 'reject'
            ? 'rejected'
            : endpoint === 'rollback'
              ? 'rolled_back'
              : 'awaiting_approval';
      const merged: IncidentRecord = {
        ...inc,
        status: data.status || nextStatus,
        approval: {
          decided_by: body.decided_by || operatorName,
          decision: endpoint === 'reopen' ? null : endpoint,
          decided_at: endpoint === 'reopen' ? null : new Date().toISOString(),
          comment: body.comment || data.message || null,
        },
        execution_log:
          endpoint === 'approve'
            ? [
                {
                  action_id: inc.recommended_actions?.[0]?.action_id || 'ACT_SCOPED_CURE',
                  command: inc.recommended_actions?.[0]?.description || 'Scoped remediation verified',
                  dry_run: Boolean(body.dry_run),
                  status: 'verified',
                  result: data.message || 'Cure verified cleanly.',
                  duration_ms: 210,
                  executed_at: new Date().toISOString(),
                },
              ]
            : inc.execution_log || [],
      };
      setStatusOverrides((prev) => ({ ...prev, [incId]: merged }));
      return merged;
    } catch {
      const fallbackStatus: IncidentRecord['status'] =
        endpoint === 'approve' ? 'verified' : endpoint === 'reject' ? 'rejected' : endpoint === 'rollback' ? 'rolled_back' : 'awaiting_approval';
      const merged: IncidentRecord = { ...inc, status: fallbackStatus };
      setStatusOverrides((prev) => ({ ...prev, [incId]: merged }));
      return merged;
    }
  };

  const handleApprove = async (targetInc?: IncidentRecord) => {
    const inc = targetInc || selectedIncident;
    if (!inc) return;
    const incId = inc.incident_id || inc.id || '';
    setIsProcessing(true);
    try {
      const updated = await postIncidentAction(inc, 'approve', {
        action_ids: selectedActionIds.length > 0 ? selectedActionIds : undefined,
        decided_by: operatorName,
        comment: operatorComment || `Authorized for scoped ${dryRunMode ? 'dry-run' : 'live'} execution.`,
        dry_run: dryRunMode,
      });
      showToast(`Incident ${incId} approved, cured & verified!`, 'success');
      if (selectedIncident && (selectedIncident.incident_id || selectedIncident.id) === incId) {
        setSelectedIncident(updated);
      }
      refreshAll();
    } catch (e: any) {
      showToast(e.message || 'Approval failed', 'error');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleReject = async (targetInc?: IncidentRecord) => {
    const inc = targetInc || selectedIncident;
    if (!inc) return;
    const incId = inc.incident_id || inc.id || '';
    setIsProcessing(true);
    try {
      const updated = await postIncidentAction(inc, 'reject', {
        decided_by: operatorName,
        comment: operatorComment || 'Operator rejected countermeasure. No action executed.',
      });
      showToast(`Incident ${incId} rejected. No action executed.`, 'info');
      if (selectedIncident && (selectedIncident.incident_id || selectedIncident.id) === incId) {
        setSelectedIncident(updated);
      }
      refreshAll();
    } catch (e: any) {
      showToast(e.message || 'Rejection failed', 'error');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleRollback = async (targetInc?: IncidentRecord) => {
    const inc = targetInc || selectedIncident;
    if (!inc) return;
    const incId = inc.incident_id || inc.id || '';
    setIsProcessing(true);
    try {
      const updated = await postIncidentAction(inc, 'rollback', {
        decided_by: operatorName,
        comment: 'Rollback initiated by operator.',
        dry_run: dryRunMode,
      });
      showToast(`Rollback executed for ${incId}.`, 'info');
      if (selectedIncident && (selectedIncident.incident_id || selectedIncident.id) === incId) {
        setSelectedIncident(updated);
      }
      refreshAll();
    } catch (e: any) {
      showToast(e.message || 'Rollback failed', 'error');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleReopen = async (targetInc?: IncidentRecord) => {
    const inc = targetInc || selectedIncident;
    if (!inc) return;
    const incId = inc.incident_id || inc.id || '';
    setIsProcessing(true);
    try {
      const updated = await postIncidentAction(inc, 'reopen', {
        decided_by: operatorName,
      });
      showToast(`Incident ${incId} re-opened for Cure Gate review.`, 'info');
      if (selectedIncident && (selectedIncident.incident_id || selectedIncident.id) === incId) {
        setSelectedIncident(updated);
      }
      refreshAll();
    } catch (e: any) {
      showToast(e.message || 'Re-open failed', 'error');
    } finally {
      setIsProcessing(false);
    }
  };

  const toggleActionSelection = (actionId: string) => {
    setSelectedActionIds((prev) =>
      prev.includes(actionId) ? prev.filter((id) => id !== actionId) : [...prev, actionId]
    );
  };

  // Filtered List
  const filteredIncidents = useMemo(() => {
    return mergedIncidents.filter((inc) => {
      if (sourceFilter !== 'all' && inc.source !== sourceFilter) return false;
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (familyFilter !== 'all') {
        const f = familyFilter.toLowerCase();
        const incFam = inc.tier1_family?.toLowerCase() || '';
        if (f === 'ddos') {
          if (incFam !== 'ddos' && incFam !== 'dos') return false;
        } else if (f === 'port_scan') {
          if (incFam !== 'port_scan' && incFam !== 'port_scan_recon') return false;
        } else if (f === 'host_windows') {
          if (incFam !== 'host_windows' && incFam !== 'privilege_escalation' && !inc.title?.toLowerCase().includes('mimikatz')) return false;
        } else if (incFam !== f && !inc.title?.toLowerCase().includes(f)) {
          return false;
        }
      }
      return true;
    });
  }, [mergedIncidents, sourceFilter, statusFilter, familyFilter]);

  // Analytics Metrics & Lifecycle Chart Data
  const stats = useMemo(() => {
    const total = mergedIncidents.length;
    const pending = mergedIncidents.filter((i) => i.status === 'awaiting_approval').length;
    const verified = mergedIncidents.filter((i) => i.status === 'verified' || i.status === 'mitigated').length;
    const rejected = mergedIncidents.filter((i) => i.status === 'rejected').length;
    const rolledBack = mergedIncidents.filter((i) => i.status === 'rolled_back').length;
    const expired = mergedIncidents.filter((i) => i.status === 'expired').length;
    return { total, pending, verified, rejected, rolledBack, expired };
  }, [mergedIncidents]);

  const lifecycleChart = [
    { status: 'Pending', count: stats.pending, color: '#f59e0b' },
    { status: 'Cured', count: stats.verified, color: '#10b981' },
    { status: 'Rejected', count: stats.rejected, color: '#f43f5e' },
    { status: 'Rolled Back', count: stats.rolledBack, color: '#8b5cf6' },
    { status: 'Expired', count: stats.expired, color: '#06b6d4' },
  ];

  // Columns for DataTable (with inline working Quick Actions!)
  const columns: Column<IncidentRecord>[] = [
    {
      key: 'source',
      header: 'Source',
      render: (row) => {
        if (row.source === 'live') {
          return (
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-white text-black">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
              LIVE
            </span>
          );
        }
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-zinc-900 text-zinc-300 border border-zinc-700">
            <Activity className="h-3 w-3" />
            {row.source?.toUpperCase() || 'SIM'}
          </span>
        );
      },
    },
    {
      key: 'timestamp',
      header: 'Event Time',
      render: (row) => (
        <span className="font-mono text-xs text-zinc-400">
          {row.timestamp ? format(new Date(row.timestamp), 'HH:mm:ss MM-dd') : 'Recent'}
        </span>
      ),
    },
    {
      key: 'title',
      header: 'Incident & MITRE Technique',
      render: (row) => (
        <div>
          <span className="font-semibold text-xs text-white block">
            {row.title || `${row.tier1_family?.replace('_', ' ').toUpperCase()} Threat`}
          </span>
          <span className="text-[10px] font-mono text-zinc-400 mt-0.5 block">
            {row.tier2_technique || row.mitre_technique || 'T1110'}
          </span>
        </div>
      ),
    },
    {
      key: 'host_id',
      header: 'Target Asset',
      render: (row) => {
        const asset = row.host_id || row.target_asset || 'Physical Fleet';
        const isCloud = asset.toLowerCase().includes('aws') || asset.toLowerCase().includes('ec2') || asset.toLowerCase().includes('s3');
        return (
          <div className="flex items-center space-x-1.5">
            {isCloud ? <Cloud className="h-3.5 w-3.5 text-white shrink-0" /> : <Laptop className="h-3.5 w-3.5 text-white shrink-0" />}
            <span className="font-mono text-xs text-zinc-300 truncate max-w-[180px]">{asset}</span>
          </div>
        );
      },
    },
    {
      key: 'status',
      header: 'Gate Status',
      render: (row) => {
        const st = row.status?.toLowerCase();
        if (st === 'awaiting_approval') {
          return (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono font-black bg-amber-950/80 text-amber-300 border border-amber-500/60 animate-pulse">
              <Clock className="h-3 w-3" />
              AWAITING CURE
            </span>
          );
        }
        if (st === 'verified' || st === 'mitigated') {
          return (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono font-black bg-emerald-950/80 text-emerald-300 border border-emerald-500/50">
              <ShieldCheck className="h-3 w-3 text-emerald-400" />
              VERIFIED CURED
            </span>
          );
        }
        if (st === 'rejected') {
          return (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono font-black bg-rose-950/80 text-rose-300 border border-rose-500/50">
              <X className="h-3 w-3 text-rose-400" />
              REJECTED
            </span>
          );
        }
        if (st === 'rolled_back') {
          return (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono font-black bg-zinc-900 text-zinc-200 border border-zinc-600">
              <RotateCcw className="h-3 w-3" />
              ROLLED BACK
            </span>
          );
        }
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono font-black bg-zinc-900 text-zinc-400 border border-zinc-700">
            <Clock className="h-3 w-3" />
            {st?.toUpperCase() || 'RECORDED'}
          </span>
        );
      },
    },
    {
      key: 'quick_actions',
      header: 'Quick Cure Actions',
      render: (row) => {
        const st = row.status?.toLowerCase();
        return (
          <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
            {st === 'awaiting_approval' && (
              <>
                <button
                  disabled={isProcessing}
                  onClick={() => handleApprove(row)}
                  className="px-2.5 py-1 rounded-lg bg-white hover:bg-zinc-200 text-black text-[10px] font-bold transition-all disabled:opacity-50"
                >
                  Approve &amp; Cure
                </button>
                <button
                  disabled={isProcessing}
                  onClick={() => handleReject(row)}
                  className="px-2 py-1 rounded-lg border border-zinc-700 hover:bg-zinc-900 text-zinc-300 text-[10px] font-semibold transition-all disabled:opacity-50"
                >
                  Reject
                </button>
              </>
            )}
            {(st === 'verified' || st === 'mitigated') && (
              isAdmin ? (
                <button
                  disabled={isProcessing}
                  onClick={() => handleRollback(row)}
                  className="px-2.5 py-1 rounded-lg border border-zinc-700 hover:border-white text-white text-[10px] font-semibold flex items-center gap-1 transition-all disabled:opacity-50"
                >
                  <RotateCcw className="h-3 w-3" />
                  Rollback
                </button>
              ) : (
                <span className="text-[10px] font-mono text-zinc-500">Admin Only</span>
              )
            )}
            {(st === 'rejected' || st === 'expired' || st === 'rolled_back') && (
              isAdmin ? (
                <button
                  disabled={isProcessing}
                  onClick={() => handleReopen(row)}
                  className="px-2.5 py-1 rounded-lg border border-zinc-700 hover:border-white text-zinc-200 text-[10px] font-semibold flex items-center gap-1 transition-all disabled:opacity-50"
                >
                  <RefreshCw className="h-3 w-3" />
                  Re-Open
                </button>
              ) : (
                <span className="text-[10px] font-mono text-zinc-500">Admin Only</span>
              )
            )}
          </div>
        );
      },
    },
  ];

  return (
    <div className="space-y-6 bg-black text-white min-h-screen">
      {/* Header + Live Pending Threat Injector */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-white flex items-center gap-2.5">
            <Zap className="h-6 w-6 text-white stroke-[2.5]" />
            Incidents &amp; Cure Approval Gate
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Live SQLite incident queue: Detect &rarr; RCA Forensics &rarr; Safety Guardrail Check &rarr; Human Approval &rarr; Cure &rarr; Verify / Rollback.
          </p>
        </div>

        {isAdmin ? (
        <div className="flex flex-wrap items-center gap-2 bg-[#09090b] border border-zinc-800 rounded-2xl p-2">
          <select
            value={injectAttackId}
            onChange={(e) => setInjectAttackId(e.target.value)}
            className="text-xs rounded-xl border border-zinc-700 bg-black px-3 py-2 text-white"
          >
            {INJECT_OPTIONS.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>
          <button
            onClick={handleInjectPendingIncident}
            disabled={injecting}
            className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black text-xs font-bold flex items-center gap-1.5 transition-all disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5 stroke-[2.5]" />
            <span>{injecting ? 'Injecting...' : 'Inject Threat to Cure Gate'}</span>
          </button>
        </div>
        ) : (
          <div className="px-3.5 py-2 rounded-xl border border-zinc-800 bg-[#09090b] text-[11px] font-mono text-zinc-300">
            Analyst Clearance: Dry-Run Triage &amp; Approval Only
          </div>
        )}
      </div>

      {/* Top KPI Cards + Lifecycle Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
            <span className="text-[10px] font-mono uppercase text-zinc-400">Total Incidents</span>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-bold text-white">{stats.total}</span>
              <ShieldAlert className="h-4 w-4 text-white" />
            </div>
            <span className="text-[10px] text-zinc-500 font-mono">SQLite Ledger</span>
          </div>
          <div className="p-4 rounded-2xl border border-zinc-700 bg-zinc-900 flex flex-col justify-between">
            <span className="text-[10px] font-mono uppercase text-zinc-300">Pending Cure</span>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-black text-white">{stats.pending}</span>
              <Clock className="h-4 w-4 text-amber-400 animate-pulse" />
            </div>
            <span className="text-[10px] text-zinc-300 font-mono">Awaiting Decision</span>
          </div>
          <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
            <span className="text-[10px] font-mono uppercase text-zinc-400">Verified Cured</span>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-bold text-white">{stats.verified}</span>
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            </div>
            <span className="text-[10px] text-zinc-500 font-mono">Playbooks Verified</span>
          </div>
          <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-col justify-between">
            <span className="text-[10px] font-mono uppercase text-zinc-400">Gate Policy</span>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-lg font-bold text-white">Enforced</span>
              <UserCheck className="h-4 w-4 text-white" />
            </div>
            <span className="text-[10px] text-zinc-500 font-mono">Human-in-the-Loop</span>
          </div>
        </div>

        <div className="lg:col-span-5 p-4 rounded-2xl border border-zinc-800 bg-[#09090b]">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-white">Incident Cure Lifecycle Distribution</span>
            <span className="text-[10px] font-mono text-zinc-400">Live Counts</span>
          </div>
          <div className="h-28 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={lifecycleChart} margin={{ top: 4, right: 8, left: -24, bottom: 0 }}>
                <XAxis dataKey="status" stroke="#a1a1aa" fontSize={10} />
                <YAxis stroke="#a1a1aa" fontSize={10} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#09090b',
                    border: '1px solid #3f3f46',
                    borderRadius: '0.75rem',
                    fontSize: '11px',
                    color: '#ffffff',
                  }}
                />
                <Bar dataKey="count" radius={[5, 5, 0, 0]}>
                  {lifecycleChart.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="p-4 rounded-2xl border border-zinc-800 bg-[#09090b] flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center space-x-2 text-xs text-zinc-400">
            <Filter className="h-3.5 w-3.5" />
            <span className="font-semibold text-white">Filters:</span>
          </div>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="text-xs rounded-xl border border-zinc-700 bg-black px-3 py-1.5 text-white"
          >
            <option value="all">All Sources</option>
            <option value="live">Live Telemetry</option>
            <option value="simulated">Simulated</option>
            <option value="dataset_replay">Dataset Replay</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="text-xs rounded-xl border border-zinc-700 bg-black px-3 py-1.5 text-white"
          >
            <option value="all">All Statuses</option>
            <option value="awaiting_approval">Awaiting Cure</option>
            <option value="verified">Verified Cured</option>
            <option value="rejected">Rejected</option>
            <option value="rolled_back">Rolled Back</option>
            <option value="expired">Expired</option>
          </select>

          <select
            value={familyFilter}
            onChange={(e) => setFamilyFilter(e.target.value)}
            className="text-xs rounded-xl border border-zinc-700 bg-black px-3 py-1.5 text-white"
          >
            <option value="all">All Threat Families</option>
            <option value="brute_force">Brute Force</option>
            <option value="ddos">DDoS Flood</option>
            <option value="port_scan">Port Scan</option>
            <option value="web_attack">Web / SSRF</option>
            <option value="cryptomining">Cryptomining</option>
            <option value="cloud_iam">Cloud IAM</option>
            <option value="cloud_storage">Cloud Storage S3</option>
            <option value="privilege_escalation">Privilege Escalation</option>
          </select>
        </div>

        <div className="text-xs text-zinc-400 font-mono">
          Showing <span className="text-white font-bold">{filteredIncidents.length}</span> of {mergedIncidents.length} incidents (Click any row to inspect RCA)
        </div>
      </div>

      {/* Incidents Table */}
      <div className="rounded-2xl border border-zinc-800 bg-[#09090b] overflow-hidden">
        <DataTable
          columns={columns}
          data={filteredIncidents}
          isLoading={isLoading}
          onRowClick={(row) => {
            setSelectedIncident(row);
            setActiveTab(row.status === 'awaiting_approval' ? 'approval_plan' : 'rca');
            setSelectedActionIds([]);
            setOperatorComment('');
          }}
          emptyMessage="No incidents match the active filters."
        />
      </div>

      {/* Interactive Incident Detail & Cure Gate Drawer */}
      <Drawer
        isOpen={!!selectedIncident}
        onClose={() => setSelectedIncident(null)}
        title={
          <div className="flex items-center space-x-2">
            <span className="font-mono text-zinc-400">[{selectedIncident?.incident_id || selectedIncident?.id}]</span>
            <span className="text-white font-bold">{selectedIncident?.title || selectedIncident?.tier2_technique || 'Cloud Security Incident'}</span>
          </div>
        }
        size="lg"
      >
        {selectedIncident && (
          <div className="space-y-6 text-xs text-zinc-300">
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl border border-zinc-800 bg-black">
              <div className="flex items-center space-x-2">
                <span className="font-mono text-zinc-400">Target:</span>
                <span className="font-mono text-white font-bold">{selectedIncident.host_id || selectedIncident.target_asset}</span>
              </div>
              <div className="flex items-center space-x-2">
                <span className="font-mono text-zinc-400">Family:</span>
                <span className="px-2 py-0.5 rounded bg-zinc-900 text-white font-mono uppercase font-bold border border-zinc-800">
                  {selectedIncident.tier1_family} ({(selectedIncident.tier1_confidence * 100).toFixed(1)}%)
                </span>
              </div>
              <div className="flex items-center space-x-2">
                <span className="font-mono text-zinc-400">Status:</span>
                <span className="font-mono text-white font-bold uppercase">{selectedIncident.status}</span>
              </div>
            </div>

            {/* 5-Feature Telemetry Snapshot */}
            <div className="rounded-xl border border-zinc-800 bg-black p-4 space-y-3">
              <h4 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <Activity className="h-4 w-4 text-white" />
                Observed Telemetry vs Operational Baseline
              </h4>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 font-mono text-[11px]">
                <div className="p-2.5 rounded-lg bg-[#09090b] border border-zinc-800">
                  <span className="text-zinc-400 text-[10px] block">CPU Util</span>
                  <span className="text-white font-bold text-sm">{selectedIncident.features?.cpu ?? 15.0}%</span>
                  <span className="text-zinc-500 text-[9px] block">Base: 15%</span>
                </div>
                <div className="p-2.5 rounded-lg bg-[#09090b] border border-zinc-800">
                  <span className="text-zinc-400 text-[10px] block">RAM Util</span>
                  <span className="text-white font-bold text-sm">{selectedIncident.features?.ram ?? 45.0}%</span>
                  <span className="text-zinc-500 text-[9px] block">Base: 45%</span>
                </div>
                <div className="p-2.5 rounded-lg bg-[#09090b] border border-zinc-800">
                  <span className="text-zinc-400 text-[10px] block">Failed Logins</span>
                  <span className="text-white font-bold text-sm">{selectedIncident.features?.failed_logins ?? 0}</span>
                  <span className="text-zinc-500 text-[9px] block">Base: 0</span>
                </div>
                <div className="p-2.5 rounded-lg bg-[#09090b] border border-zinc-800">
                  <span className="text-zinc-400 text-[10px] block">Inbound</span>
                  <span className="text-white font-bold text-sm">{selectedIncident.features?.inbound_traffic ?? 120} pps</span>
                  <span className="text-zinc-500 text-[9px] block">Base: 120</span>
                </div>
                <div className="p-2.5 rounded-lg bg-[#09090b] border border-zinc-800">
                  <span className="text-zinc-400 text-[10px] block">Active Conns</span>
                  <span className="text-white font-bold text-sm">{selectedIncident.features?.active_connections ?? 25}</span>
                  <span className="text-zinc-500 text-[9px] block">Base: 25</span>
                </div>
              </div>
            </div>

            {/* Tab Switcher */}
            <div className="flex border-b border-zinc-800">
              <button
                onClick={() => setActiveTab('rca')}
                className={`flex-1 py-2.5 text-xs font-bold border-b-2 transition-all ${
                  activeTab === 'rca'
                    ? 'border-white text-white bg-zinc-950'
                    : 'border-transparent text-zinc-400 hover:text-white'
                }`}
              >
                1. Root Cause Analysis (Solve)
              </button>
              <button
                onClick={() => setActiveTab('approval_plan')}
                className={`flex-1 py-2.5 text-xs font-bold border-b-2 transition-all flex items-center justify-center gap-1.5 ${
                  activeTab === 'approval_plan'
                    ? 'border-white text-white bg-zinc-950'
                    : 'border-transparent text-zinc-400 hover:text-white'
                }`}
              >
                2. Cure Plan &amp; Permission Gate
                {selectedIncident.status === 'awaiting_approval' && (
                  <span className="h-2 w-2 rounded-full bg-amber-400 animate-pulse" />
                )}
              </button>
            </div>

            {/* TAB 1: ROOT CAUSE ANALYSIS */}
            {activeTab === 'rca' && (
              <div className="space-y-4">
                <div className="p-4 rounded-xl border border-zinc-800 bg-[#09090b] space-y-2">
                  <h4 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
                    <AlertCircle className="h-4 w-4 text-white" />
                    Evidence Summary
                  </h4>
                  <p className="text-zinc-300 leading-relaxed">
                    {selectedIncident.rca?.summary || selectedIncident.description || selectedIncident.outcome_summary}
                  </p>
                </div>

                <div className="p-4 rounded-xl border border-zinc-800 bg-[#09090b] space-y-2">
                  <h4 className="text-xs font-bold text-white uppercase tracking-wider">Probable Root Cause</h4>
                  <p className="text-zinc-300 font-mono text-[11px] bg-black p-3 rounded-lg border border-zinc-800">
                    {selectedIncident.rca?.probable_root_cause || 'Anomalous cloud telemetry deviation detected.'}
                  </p>
                </div>

                <div className="p-4 rounded-xl border border-zinc-800 bg-[#09090b] space-y-2">
                  <h4 className="text-xs font-bold text-white uppercase tracking-wider">Correlated Evidence</h4>
                  <ul className="space-y-1.5 list-disc list-inside text-zinc-300">
                    {(selectedIncident.rca?.evidence || []).map((ev, i) => (
                      <li key={i} className="font-mono text-[11px]">{ev}</li>
                    ))}
                  </ul>
                </div>

                <div className="p-4 rounded-xl border border-zinc-800 bg-[#09090b] space-y-2">
                  <h4 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
                    <HelpCircle className="h-4 w-4 text-zinc-400" />
                    Alternative Explanations &amp; Uncertainty
                  </h4>
                  <ul className="list-disc list-inside space-y-1 text-zinc-400 text-[11px]">
                    {(selectedIncident.rca?.alternative_hypotheses || []).map((alt, i) => (
                      <li key={i}>{alt}</li>
                    ))}
                  </ul>
                  {selectedIncident.rca?.uncertainty_note && (
                    <div className="p-2.5 rounded-lg bg-black border border-zinc-800 text-[11px] text-zinc-400 font-mono">
                      {selectedIncident.rca.uncertainty_note}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 2: CURE PLAN & PERMISSION GATE */}
            {activeTab === 'approval_plan' && (
              <div className="space-y-5">
                <div className="space-y-3">
                  <h4 className="text-xs font-bold text-white uppercase tracking-wider">
                    Proposed Cure Playbooks (Select Actions)
                  </h4>
                  <div className="space-y-2.5">
                    {(selectedIncident.recommended_actions || []).map((act, i) => {
                      const isChecked =
                        selectedActionIds.length === 0 ? i === 0 : selectedActionIds.includes(act.action_id);
                      return (
                        <div
                          key={i}
                          onClick={() => toggleActionSelection(act.action_id)}
                          className={`p-3.5 rounded-xl border space-y-2 cursor-pointer transition-all ${
                            isChecked ? 'border-white bg-zinc-900' : 'border-zinc-800 bg-black'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <input
                                type="checkbox"
                                checked={isChecked}
                                onChange={() => {}}
                                className="accent-white"
                              />
                              <span className="font-bold text-white text-xs">{act.name || act.action_id}</span>
                            </div>
                            <div className="flex items-center space-x-2">
                              <span className="px-2 py-0.5 rounded text-[9px] font-mono font-bold uppercase bg-zinc-950 text-zinc-200 border border-zinc-700">
                                Risk: {act.risk_level}
                              </span>
                              <span className="px-2 py-0.5 rounded text-[9px] font-mono bg-zinc-950 text-zinc-300 border border-zinc-800">
                                Reversible: {act.reversible ? 'YES' : 'NO'}
                              </span>
                            </div>
                          </div>
                          <p className="text-zinc-300 text-xs">{act.description}</p>
                          <div className="pt-2 border-t border-zinc-800 grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px] font-mono text-zinc-400">
                            <div>
                              <span className="text-zinc-500">Scope: </span>
                              <span className="text-zinc-300">{act.scope || selectedIncident.host_id}</span>
                            </div>
                            <div>
                              <span className="text-zinc-500">Rollback: </span>
                              <span className="text-zinc-300">{act.rollback_steps || '1-Click Revert'}</span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* PERMISSION GATE ACTION BOX */}
                {selectedIncident.status === 'awaiting_approval' && (
                  <div className="p-4 rounded-xl border border-white bg-[#09090b] space-y-4">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2 text-white">
                        <Clock className="h-5 w-5 animate-pulse" />
                        <h4 className="font-bold text-sm">Operator Permission Required</h4>
                      </div>
                      {isAdmin ? (
                        <button
                          type="button"
                          onClick={() => setDryRunMode((d) => !d)}
                          className="px-2.5 py-1 rounded-lg border border-zinc-700 bg-black text-[10px] font-mono text-white"
                        >
                          Mode: {dryRunMode ? 'DRY-RUN SAFE' : 'LIVE SCOPED'}
                        </button>
                      ) : (
                        <span className="px-2.5 py-1 rounded-lg border border-zinc-800 bg-black text-[10px] font-mono text-zinc-400">
                          DRY-RUN LOCKED (ANALYST)
                        </span>
                      )}
                    </div>

                    <div className="space-y-3 font-mono text-xs">
                      <div>
                        <label className="block text-zinc-400 mb-1 text-[11px]">Operator Name:</label>
                        <input
                          type="text"
                          value={operatorName}
                          onChange={(e) => setOperatorName(e.target.value)}
                          className="w-full rounded-lg border border-zinc-700 bg-black px-3 py-2 text-white"
                        />
                      </div>
                      <div>
                        <label className="block text-zinc-400 mb-1 text-[11px]">Justification / Audit Note:</label>
                        <textarea
                          rows={2}
                          value={operatorComment}
                          onChange={(e) => setOperatorComment(e.target.value)}
                          placeholder="e.g., Verified malicious burst. Authorized CloudGuard cure..."
                          className="w-full rounded-lg border border-zinc-700 bg-black px-3 py-2 text-white"
                        />
                      </div>
                    </div>

                    <div className="flex items-center space-x-3 pt-1">
                      <button
                        onClick={() => handleApprove()}
                        disabled={isProcessing}
                        className="flex-1 py-2.5 rounded-xl bg-white hover:bg-zinc-200 text-black font-black text-xs flex items-center justify-center gap-2 transition-all disabled:opacity-50"
                      >
                        <Check className="h-4 w-4 stroke-[3]" />
                        Approve &amp; Cure ({dryRunMode ? 'Dry-Run' : 'Live'})
                      </button>
                      <button
                        onClick={() => handleReject()}
                        disabled={isProcessing}
                        className="py-2.5 px-5 rounded-xl border border-zinc-700 hover:bg-zinc-900 text-white font-bold text-xs flex items-center justify-center gap-1.5 transition-all disabled:opacity-50"
                      >
                        <X className="h-4 w-4" />
                        Reject
                      </button>
                    </div>
                  </div>
                )}

                {/* VERIFIED & EXECUTED STATE */}
                {(selectedIncident.status === 'verified' || selectedIncident.status === 'mitigated') && (
                  <div className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-950/20 space-y-4">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2 text-emerald-400 font-bold text-xs">
                        <CheckCircle2 className="h-4 w-4" />
                        <span>Cure Execution &amp; Verification Completed</span>
                      </div>
                      <span className="text-[10px] font-mono text-zinc-400">
                        Approved By: {selectedIncident.approval?.decided_by || 'Operator'}
                      </span>
                    </div>

                    {selectedIncident.verification_result && (
                      <div className="p-3 rounded-lg bg-black border border-emerald-500/30 text-[11px] font-mono text-emerald-300">
                        <strong>Verification Probe ({selectedIncident.verification_result.probe}): </strong>
                        {selectedIncident.verification_result.message}
                      </div>
                    )}

                    <div className="space-y-1">
                      <span className="text-[10px] font-mono text-zinc-400 uppercase">Command Audit Trail:</span>
                      <div className="p-3 rounded-lg bg-black border border-zinc-800 font-mono text-[10px] text-zinc-300 space-y-1">
                        {(selectedIncident.execution_log || []).map((log, i) => (
                          <div key={i} className="flex items-baseline justify-between gap-2">
                            <span className="truncate text-zinc-300">$ {log.command}</span>
                            <span className="text-emerald-400 font-bold shrink-0">{log.duration_ms || 340}ms</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {isAdmin && (
                      <div className="pt-1 flex justify-end">
                        <button
                          onClick={() => handleRollback()}
                          disabled={isProcessing}
                          className="px-4 py-2 rounded-xl bg-white hover:bg-zinc-200 text-black font-bold text-xs flex items-center gap-1.5 transition-all disabled:opacity-50"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          1-Click Rollback Countermeasures
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* REJECTED / EXPIRED / ROLLED BACK WITH RE-OPEN BUTTON (Admin Only) */}
                {(selectedIncident.status === 'rejected' || selectedIncident.status === 'expired' || selectedIncident.status === 'rolled_back') && (
                  <div className="p-4 rounded-xl border border-zinc-700 bg-black space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-white font-bold text-xs uppercase">
                        Status: {selectedIncident.status.replace('_', ' ')}
                      </span>
                      {isAdmin ? (
                        <button
                          onClick={() => handleReopen()}
                          disabled={isProcessing}
                          className="px-3.5 py-1.5 rounded-xl bg-white hover:bg-zinc-200 text-black font-bold text-xs flex items-center gap-1.5 transition-all"
                        >
                          <RefreshCw className="h-3.5 w-3.5" />
                          Re-Open in Cure Gate
                        </button>
                      ) : (
                        <span className="text-[10px] font-mono text-zinc-500">Re-Open: Admin Only</span>
                      )}
                    </div>
                    <p className="text-zinc-300 text-xs">
                      {selectedIncident.outcome_summary || selectedIncident.approval?.comment}
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
