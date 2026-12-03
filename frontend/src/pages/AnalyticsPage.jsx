import { useCallback, useEffect, useState } from "react";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Download } from "lucide-react";
import api from "../api/client";

export default function AnalyticsPage() {
  const [overview, setOverview] = useState(null);
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");

  const loadAnalytics = useCallback(async () => {
    const params = {};
    if (startDate) params.start_date = `${startDate}T00:00:00Z`;
    if (endDate) params.end_date = `${endDate}T23:59:59Z`;
    const res = await api.get("/analytics/overview", { params });
    setOverview(res.data);
  }, [startDate, endDate]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  const downloadFile = async (format) => {
    const res = await api.get(`/analytics/export/${format}`, { responseType: "blob" });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement("a");
    a.href = url;
    a.download = `security-report.${format}`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  if (!overview) {
    return <p className="text-sm text-muted">Loading security analytics...</p>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">Analytics & Reports</h1>
          <p className="text-xs text-muted">
            Attack trends, incident resolution KPIs, ML model evaluation metrics, and exports
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="date"
            className="input-field w-40"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
          />
          <input
            type="date"
            className="input-field w-40"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
          />
          <button type="button" onClick={() => downloadFile("csv")} className="btn-secondary">
            <Download className="h-4 w-4" /> Export CSV
          </button>
          <button type="button" onClick={() => downloadFile("pdf")} className="btn-primary">
            <Download className="h-4 w-4" /> Export PDF
          </button>
        </div>
      </div>

      {/* Resolution KPIs */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="card p-4">
          <p className="text-xs text-muted">Total Incidents</p>
          <p className="mt-1 text-xl font-semibold text-ink">
            {overview.resolution_stats.total_incidents}
          </p>
        </div>
        <div className="card p-4">
          <p className="text-xs text-muted">Resolved Incidents</p>
          <p className="mt-1 text-xl font-semibold text-success">
            {overview.resolution_stats.resolved_incidents}
          </p>
        </div>
        <div className="card p-4">
          <p className="text-xs text-muted">Resolution Rate</p>
          <p className="mt-1 text-xl font-semibold text-accent">
            {overview.resolution_stats.resolution_rate}%
          </p>
        </div>
        <div className="card p-4">
          <p className="text-xs text-muted">Mean Time to Resolve</p>
          <p className="mt-1 text-xl font-semibold text-ink">
            {overview.resolution_stats.avg_resolution_minutes} min
          </p>
        </div>
      </div>

      {/* Trend Chart */}
      <div className="card p-5">
        <h2 className="text-sm font-semibold text-ink">Traffic & Attack Trend Timeline</h2>
        <div className="mt-4 h-72">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={overview.attack_trends}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
              <XAxis dataKey="date" tick={{ fontSize: 12, fill: "#687588" }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: "#687588" }} />
              <Tooltip />
              <Legend />
              <Line type="monotone" dataKey="normal" stroke="#16A36A" strokeWidth={2} name="Normal" />
              <Line type="monotone" dataKey="malicious" stroke="#DC4444" strokeWidth={2} name="Malicious" />
              <Line type="monotone" dataKey="anomalies" stroke="#D99A21" strokeWidth={2} name="Anomalies" />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Model Performance Metrics */}
      <div className="card p-5 space-y-4">
        <h2 className="text-sm font-semibold text-ink">ML Model Evaluation Metrics</h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {overview.model_performance.map((m) => (
            <div key={`${m.name}-${m.version}`} className="rounded-md border border-slate-200 p-4 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <p className="font-semibold text-ink">
                  {m.algorithm} (v{m.version})
                </p>
                <span className="rounded bg-blue-50 px-2 py-0.5 text-accent font-medium">
                  {m.is_active ? "Active" : "Archived"}
                </span>
              </div>
              {m.model_type === "random_forest" ? (
                <div className="grid grid-cols-2 gap-2 pt-1 text-muted">
                  <span>Accuracy: <strong className="text-ink">{m.metrics.accuracy}</strong></span>
                  <span>Precision: <strong className="text-ink">{m.metrics.precision_weighted}</strong></span>
                  <span>Recall: <strong className="text-ink">{m.metrics.recall_weighted}</strong></span>
                  <span>F1-Score: <strong className="text-ink">{m.metrics.f1_weighted}</strong></span>
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-2 pt-1 text-muted">
                  <span>Attack Recall: <strong className="text-ink">{m.metrics.attack_detection_rate}</strong></span>
                  <span>False Alarm Rate: <strong className="text-ink">{m.metrics.normal_false_alarm_rate}</strong></span>
                  <span>Binary Precision: <strong className="text-ink">{m.metrics.binary_precision}</strong></span>
                  <span>Binary F1: <strong className="text-ink">{m.metrics.binary_f1}</strong></span>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
