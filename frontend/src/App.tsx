import { useEffect, useState } from "react";
import {
  Clock,
  Database,
  KeyRound,
  Lock,
  RefreshCw,
  Server,
  ShieldAlert,
  Terminal,
} from "lucide-react";

interface Metrics {
  managed_assets: number;
  privileged_identities: number;
  active_sessions: number;
  dynamic_credentials: number;
  pending_approvals: number;
  security_findings: number;
}

interface Asset {
  asset_id: string;
  hostname: string;
  asset_type: string;
  owner_employee_id: string;
  sensitivity: string;
  status: string;
}

interface PrivAccount {
  priv_account_id: string;
  asset_id: string;
  account_name: string;
  account_type: string;
  owner_employee_id: string | null;
  vault_path: string;
  rotation_status: string;
  last_rotated_at: string | null;
}

interface JitRequest {
  request_id: string;
  employee_id: string;
  username: string;
  asset_id: string;
  justification: string;
  duration_minutes: number;
  status: string;
  manager_approved: boolean;
  owner_approved: boolean;
  is_break_glass: boolean;
  expires_at: string | null;
}

interface Lease {
  lease_id: string;
  employee_id: string;
  target_database: string;
  role_name: string;
  issued_username: string;
  status: string;
  expires_at: string;
}

interface SessionItem {
  session_id: string;
  employee_id: string;
  asset_id: string;
  protocol: string;
  recording_supported: boolean;
  recording_note: string | null;
  status: string;
  started_at: string;
}

interface Finding {
  finding_id: string;
  rule_id: string;
  source_system: string;
  severity: string;
  title: string;
  detail: string;
  status: string;
}

const BASE = import.meta.env.VITE_API_BASE ?? "";
let pamToken: string | null = null;

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  if (!pamToken) {
    const t = await fetch(`${BASE}/api/auth/dev-token`, { method: "POST" }).then((r) => r.json());
    pamToken = t.access_token;
  }
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${pamToken}`,
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) throw new Error(await res.text());
  return (await res.json()) as T;
}

export function App() {
  const [tab, setTab] = useState<"overview" | "jit" | "leases" | "sessions" | "findings">("overview");
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [accounts, setAccounts] = useState<PrivAccount[]>([]);
  const [requests, setRequests] = useState<JitRequest[]>([]);
  const [leases, setLeases] = useState<Lease[]>([]);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [health, setHealth] = useState<Record<string, { healthy: boolean; detail: string }>>({});
  const [warning, setWarning] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  const [jitAsset, setJitAsset] = useState("linux-app-01");
  const [jitDuration, setJitDuration] = useState(30);
  const [jitReason, setJitReason] = useState("Production application service diagnostic patch");
  const [dbTarget, setDbTarget] = useState<"postgres-finance" | "postgres-hr">("postgres-finance");
  const [oneTimeCred, setOneTimeCred] = useState<{ username: string; password: string; lease_id: string } | null>(null);

  async function refresh() {
    try {
      const [m, a, p, r, l, s, f, h] = await Promise.all([
        api<Metrics>("/api/dashboard/metrics"),
        api<{ items: Asset[] }>("/api/assets"),
        api<{ items: PrivAccount[] }>("/api/privileged-accounts"),
        api<{ items: JitRequest[] }>("/api/privileged-requests"),
        api<{ items: Lease[] }>("/api/credential-leases"),
        api<{ items: SessionItem[] }>("/api/sessions"),
        api<{ items: Finding[] }>("/api/security/findings"),
        fetch(`${BASE}/api/health`).then((x) => x.json()),
      ]);
      setMetrics(m);
      setAssets(a.items);
      setAccounts(p.items);
      setRequests(r.items);
      setLeases(l.items);
      setSessions(s.items);
      setFindings(f.items);
      setHealth(h.dependencies ?? {});
      setWarning(h.integration_warning ?? null);
    } catch (err) {
      setBanner(`PrivilegeGuard API error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function submitJit(e: React.FormEvent) {
    e.preventDefault();
    const res = await api<{ request_id: string }>("/api/privileged-requests", {
      method: "POST",
      body: JSON.stringify({
        employee_id: "EMP-0006",
        username: "rahul.sharma",
        asset_id: jitAsset,
        justification: jitReason,
        duration_minutes: jitDuration,
      }),
    });
    setBanner(`Submitted JIT request ${res.request_id} (requires manager + asset owner approval).`);
    await refresh();
  }

  async function decideJit(id: string, stage: "manager" | "owner", decision: "approved" | "rejected") {
    await api(`/api/privileged-requests/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({
        stage,
        decision,
        approver_employee_id: stage === "manager" ? "EMP-0002" : "EMP-0001",
      }),
    });
    setBanner(`Recorded ${stage} ${decision} decision.`);
    await refresh();
  }

  async function requestDynamicDb() {
    const res = await api<{ lease_id: string; username: string; password: string }>("/api/dynamic-credentials", {
      method: "POST",
      body: JSON.stringify({
        employee_id: "EMP-0006",
        target_database: dbTarget,
        justification: "Read-only financial audit verification",
        duration_minutes: 30,
      }),
    });
    setOneTimeCred(res);
    setBanner(`Issued dynamic DB lease ${res.lease_id} via OpenBao.`);
    await refresh();
  }

  async function revokeLease(leaseId: string) {
    await api(`/api/credential-leases/${encodeURIComponent(leaseId)}/revoke`, { method: "POST" });
    setBanner(`Revoked dynamic credential lease ${leaseId}.`);
    await refresh();
  }

  async function rotateSecret(privId: string) {
    const res = await api<{ rotation_status: string; detail?: string }>(`/api/credentials/${privId}/rotate`, { method: "POST" });
    setBanner(`Credential rotation outcome: ${res.rotation_status}${res.detail ? ` (${res.detail})` : ""}`);
    await refresh();
  }

  async function sweepExpired() {
    const res = await api<{ expired_authorizations: number; revoked_leases: number }>("/api/jit/expire", { method: "POST" });
    setBanner(`Expiry sweep complete: ${res.expired_authorizations} authorizations, ${res.revoked_leases} leases revoked.`);
    await refresh();
  }

  async function runScan() {
    const res = await api<{ total_open_findings: number }>("/api/security/scan", { method: "POST" });
    setBanner(`Security scan completed. Open findings: ${res.total_open_findings}`);
    await refresh();
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="text-xs uppercase tracking-wider text-amber-400 font-semibold">Nexora Technologies · PrivilegeGuard</div>
            <h1 className="text-2xl font-bold text-white">Privileged Access, OpenBao Vault &amp; Security Monitoring</h1>
          </div>
          <div className="flex flex-wrap gap-2">
            {(["overview", "jit", "leases", "sessions", "findings"] as const).map((t) => (
              <button key={t} onClick={() => setTab(t)} className={`px-3 py-1.5 rounded-lg text-sm font-medium capitalize ${tab === t ? "bg-amber-600 text-white" : "bg-slate-800"}`}>
                {t}
              </button>
            ))}
            <button onClick={() => void sweepExpired()} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs inline-flex items-center gap-1">
              <Clock className="w-3.5 h-3.5" /> Expire JIT/Leases
            </button>
            <button onClick={() => void runScan()} className="px-3 py-1.5 rounded-lg bg-rose-700 hover:bg-rose-600 text-xs inline-flex items-center gap-1">
              <ShieldAlert className="w-3.5 h-3.5" /> Run Wazuh Scan
            </button>
          </div>
        </header>

        {warning && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-950/60 px-4 py-2 text-xs text-amber-200">
            Integration Warning: {warning}
          </div>
        )}
        {banner && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/60 px-4 py-2 text-sm text-emerald-200 flex justify-between">
            <span>{banner}</span>
            <button onClick={() => setBanner(null)} className="text-xs text-emerald-400">Dismiss</button>
          </div>
        )}

        <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
          {[
            { label: "Managed Assets", value: metrics?.managed_assets ?? 0 },
            { label: "Privileged Identities", value: metrics?.privileged_identities ?? 0 },
            { label: "Active Sessions", value: metrics?.active_sessions ?? 0 },
            { label: "Dynamic Credentials", value: metrics?.dynamic_credentials ?? 0 },
            { label: "Pending Approvals", value: metrics?.pending_approvals ?? 0 },
            { label: "Security Findings", value: metrics?.security_findings ?? 0 },
          ].map((c) => (
            <div key={c.label} className="rounded-xl border border-slate-800 bg-slate-900 p-4">
              <div className="text-xs text-slate-400">{c.label}</div>
              <div className="text-2xl font-bold mt-1">{c.value}</div>
            </div>
          ))}
        </div>

        {tab === "overview" && (
          <div className="grid lg:grid-cols-2 gap-6">
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-2">
              <h2 className="text-sm font-semibold flex items-center gap-2"><Server className="w-4 h-4 text-amber-400" /> Managed Infrastructure Assets</h2>
              {assets.map((a) => (
                <div key={a.asset_id} className="flex justify-between items-center text-xs bg-slate-950/70 rounded px-3 py-2">
                  <div>
                    <div className="font-semibold text-white">{a.asset_id}</div>
                    <div className="text-slate-400">{a.hostname} · owner {a.owner_employee_id}</div>
                  </div>
                  <span className="uppercase px-2 py-0.5 rounded bg-slate-800">{a.sensitivity}</span>
                </div>
              ))}
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-2">
                <h2 className="text-sm font-semibold flex items-center gap-2"><Lock className="w-4 h-4 text-emerald-400" /> Vault &amp; PAM Service Health</h2>
                {Object.entries(health).map(([k, v]) => (
                  <div key={k} className="flex justify-between text-xs bg-slate-950/70 rounded px-3 py-2">
                    <span className="uppercase">{k}</span>
                    <span className={v.healthy ? "text-emerald-400" : "text-amber-400"}>{v.detail}</span>
                  </div>
                ))}
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-2">
                <h2 className="text-sm font-semibold flex items-center gap-2"><KeyRound className="w-4 h-4 text-amber-400" /> Vaulted Accounts (Secrets Redacted)</h2>
                {accounts.map((acc) => (
                  <div key={acc.priv_account_id} className="flex justify-between items-center text-xs bg-slate-950/70 rounded px-3 py-2">
                    <div>
                      <span className="font-mono text-white">{acc.asset_id} / {acc.account_name}</span>
                      <div className="text-slate-400">{acc.vault_path} · status: {acc.rotation_status}</div>
                    </div>
                    <button onClick={() => void rotateSecret(acc.priv_account_id)} className="text-amber-400 hover:underline inline-flex items-center gap-1">
                      <RefreshCw className="w-3 h-3" /> Rotate
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {tab === "jit" && (
          <div className="space-y-4">
            <form onSubmit={(e) => void submitJit(e)} className="rounded-xl border border-slate-800 bg-slate-900 p-4 grid md:grid-cols-4 gap-3 items-end">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Target Asset</label>
                <select value={jitAsset} onChange={(e) => setJitAsset(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                  {assets.map((a) => <option key={a.asset_id} value={a.asset_id}>{a.asset_id}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Duration (minutes)</label>
                <select value={jitDuration} onChange={(e) => setJitDuration(Number(e.target.value))} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                  <option value={15}>15 min</option>
                  <option value={30}>30 min</option>
                  <option value={60}>60 min</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Business Justification</label>
                <input value={jitReason} onChange={(e) => setJitReason(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" />
              </div>
              <button type="submit" className="rounded-lg bg-amber-600 hover:bg-amber-500 px-4 py-2 text-sm font-medium">
                Request JIT Access
              </button>
            </form>
            <div className="space-y-2">
              {requests.map((r) => (
                <div key={r.request_id} className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex flex-wrap justify-between items-center gap-3">
                  <div>
                    <div className="text-sm font-semibold">{r.username} → {r.asset_id} ({r.duration_minutes}m)</div>
                    <div className="text-xs text-slate-400">{r.justification}</div>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="px-2 py-1 rounded bg-slate-800 uppercase">{r.status}</span>
                    {r.status === "pending" && !r.manager_approved && (
                      <button onClick={() => void decideJit(r.request_id, "manager", "approved")} className="text-emerald-400 hover:underline">Manager Approve</button>
                    )}
                    {r.status === "pending" && !r.owner_approved && (
                      <button onClick={() => void decideJit(r.request_id, "owner", "approved")} className="text-sky-400 hover:underline">Owner Approve</button>
                    )}
                    {r.status === "pending" && (
                      <button onClick={() => void decideJit(r.request_id, "manager", "rejected")} className="text-rose-400 hover:underline">Reject</button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "leases" && (
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex flex-wrap items-center gap-3">
              <Database className="w-5 h-5 text-amber-400" />
              <select value={dbTarget} onChange={(e) => setDbTarget(e.target.value as "postgres-finance" | "postgres-hr")} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
                <option value="postgres-finance">Finance PostgreSQL (finance-readonly)</option>
                <option value="postgres-hr">HR PostgreSQL (hr-readonly)</option>
              </select>
              <button onClick={() => void requestDynamicDb()} className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-sm font-medium">
                Issue Dynamic Ephemeral Credential
              </button>
            </div>
            {oneTimeCred && (
              <div className="rounded-xl border border-amber-500/40 bg-amber-950/50 p-4 text-xs font-mono space-y-1">
                <div className="text-amber-300 font-semibold">One-Time Ephemeral Lease Issued (Not Persisted)</div>
                <div>Lease ID: {oneTimeCred.lease_id}</div>
                <div>Username: {oneTimeCred.username}</div>
                <div>Password: {oneTimeCred.password}</div>
              </div>
            )}
            <div className="space-y-2">
              {leases.map((l) => (
                <div key={l.lease_id} className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex justify-between items-center text-xs">
                  <div>
                    <div className="font-mono text-white">{l.issued_username} @ {l.target_database} ({l.role_name})</div>
                    <div className="text-slate-400">Lease: {l.lease_id} · expires {l.expires_at}</div>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="uppercase px-2 py-0.5 rounded bg-slate-800">{l.status}</span>
                    {l.status === "active" && (
                      <button onClick={() => void revokeLease(l.lease_id)} className="text-rose-400 hover:underline">Revoke</button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "sessions" && (
          <div className="space-y-2">
            {sessions.map((s) => (
              <div key={s.session_id} className="rounded-xl border border-slate-800 bg-slate-900 p-4 text-xs flex justify-between">
                <div>
                  <div className="font-semibold text-white flex items-center gap-1.5"><Terminal className="w-3.5 h-3.5" /> {s.employee_id} → {s.asset_id} ({s.protocol})</div>
                  <div className="text-slate-400 mt-1">{s.recording_note}</div>
                </div>
                <span className="uppercase px-2 py-1 h-fit rounded bg-slate-800">{s.status}</span>
              </div>
            ))}
          </div>
        )}

        {tab === "findings" && (
          <div className="space-y-2">
            {findings.map((f) => (
              <div key={f.finding_id} className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                <div className="flex justify-between text-xs font-mono text-rose-300">
                  <span>{f.rule_id} · {f.severity.toUpperCase()} · {f.source_system}</span>
                  <span>{f.status}</span>
                </div>
                <div className="text-sm font-semibold text-white mt-1">{f.title}</div>
                <div className="text-xs text-slate-400 mt-1">{f.detail}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
