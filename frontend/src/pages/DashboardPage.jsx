import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertOctagon, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import api from "../api/client";
import StatCard from "../components/StatCard";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useRealtime } from "../context/RealtimeContext";

const PIE_COLORS = ["#16A36A", "#DC4444"];

export default function DashboardPage() {
  const { isAnalystOrAdmin } = useAuth();
  const { connected, lastTick } = useRealtime();
  const [summary, setSummary] = useState(null);
  const [simulating, setSimulating] = useState(false);

  const loadDashboard = useCallback(async () => {
    const res = await api.get("/analytics/dashboard");
    setSummary(res.data);
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard, lastTick]);

  const handleSimulate = async () => {
    setSimulating(true);
    try {
      await api.post("/traffic/simulate", { count: 16, malicious_ratio: 0.45 });
      await loadDashboard();
    } finally {
      setSimulating(false);
    }
  };

  if (!summary) {
    return <p className="text-sm text-muted">Loading security telemetry...</p>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">Security Operations Dashboard</h1>
          <p className="text-xs text-muted">
            Live ML threat telemetry, incident posture, and attack surface metrics
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-2 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-ink">
            <span className={`h-2 w-2 rounded-full ${connected ? "bg-success" : "bg-warning"}`} />
            {connected ? "Monitoring Active" : "Polling Mode"}
          </span>
          {isAnalystOrAdmin && (
            <button
              type="button"
              onClick={handleSimulate}
              disabled={simulating}
              className="btn-primary"
            >
              <Play className="h-3.5 w-3.5" />
              {simulating ? "Analyzing Burst..." : "Simulate Traffic Burst"}
            </button>
          )}
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Total Network Events"
          value={summary.total_events}
          subtitle={`${summary.normal_events} classified normal`}
          icon={Activity}
          tone="accent"
        />
        <StatCard
          title="Detected Threats"
          value={summary.detected_threats}
          subtitle="Flagged by Random Forest / Isolation Forest"
          icon={ShieldAlert}
          tone="warning"
        />
        <StatCard
          title="Critical Incidents"
          value={summary.critical_incidents}
          subtitle={`${summary.open_incidents} currently Open`}
          icon={AlertOctagon}
          tone="critical"
        />
        <StatCard
          title="Tracked Incidents"
          value={summary.total_incidents}
          subtitle="Correlated security cases"
          icon={ShieldCheck}
          tone="success"
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-ink">Attack Category Distribution</h2>
          <p className="mb-4 text-xs text-muted">ML predictions across monitored flows</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.attack_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="name" tick={{ fontSize: 12, fill: "#687588" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: "#687588" }} />
                <Tooltip />
                <Bar dataKey="value" fill="#2563EB" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card p-5">
          <h2 className="text-sm font-semibold text-ink">Normal vs. Malicious Traffic</h2>
          <p className="mb-4 text-xs text-muted">Overall classification ratio</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={summary.traffic_breakdown}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={2}
                >
                  {summary.traffic_breakdown.map((entry, idx) => (
                    <Cell key={entry.name} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex justify-center gap-6 text-xs text-muted">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-success" /> Normal ({summary.normal_events})
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-critical" /> Malicious ({summary.detected_threats})
            </span>
          </div>
        </div>
      </div>

      {/* Recent Incidents */}
      <div className="card overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-ink">Recent Security Incidents</h2>
            <p className="text-xs text-muted">Latest escalated alerts requiring review</p>
          </div>
          <Link to="/incidents" className="text-xs font-medium text-accent hover:underline">
            View all incidents
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-5 py-3 font-semibold">Code</th>
                <th className="px-5 py-3 font-semibold">Incident</th>
                <th className="px-5 py-3 font-semibold">Category</th>
                <th className="px-5 py-3 font-semibold">Source IP</th>
                <th className="px-5 py-3 font-semibold">Severity</th>
                <th className="px-5 py-3 font-semibold">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {summary.recent_incidents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-6 text-center text-muted">
                    No incidents recorded yet. Simulate or ingest traffic to begin monitoring.
                  </td>
                </tr>
              ) : (
                summary.recent_incidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3 font-mono font-medium text-accent">
                      <Link to={`/incidents/${inc.id}`} className="hover:underline">
                        {inc.incident_code}
                      </Link>
                    </td>
                    <td className="px-5 py-3 text-ink">{inc.title}</td>
                    <td className="px-5 py-3 text-muted">{inc.attack_category}</td>
                    <td className="px-5 py-3 font-mono text-ink">{inc.source_ip}</td>
                    <td className="px-5 py-3">
                      <StatusBadge value={inc.severity} />
                    </td>
                    <td className="px-5 py-3">
                      <StatusBadge value={inc.status} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
