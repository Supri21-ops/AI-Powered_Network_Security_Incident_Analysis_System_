import { useCallback, useEffect, useState } from "react";
import api from "../api/client";
import Pagination from "../components/Pagination";
import StatusBadge from "../components/StatusBadge";
import { useRealtime } from "../context/RealtimeContext";

export default function ThreatsPage() {
  const { lastTick } = useRealtime();
  const [predictions, setPredictions] = useState([]);
  const [summary, setSummary] = useState(null);
  const [meta, setMeta] = useState(null);
  const [page, setPage] = useState(1);
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [anomalyOnly, setAnomalyOnly] = useState(false);

  const loadData = useCallback(async () => {
    const params = { page, page_size: 15 };
    if (category) params.attack_category = category;
    if (severity) params.severity = severity;
    if (anomalyOnly) params.is_anomaly = true;

    const [predRes, sumRes] = await Promise.all([
      api.get("/threats/predictions", { params }),
      api.get("/threats/summary"),
    ]);
    setPredictions(predRes.data.items);
    setMeta(predRes.data.meta);
    setSummary(sumRes.data);
  }, [page, category, severity, anomalyOnly]);

  useEffect(() => {
    loadData();
  }, [loadData, lastTick]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">ML Threat Detection Engine</h1>
        <p className="text-xs text-muted">
          Random Forest attack classifications, confidence probabilities, and Isolation Forest anomaly signals
        </p>
      </div>

      {summary && (
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <div className="card p-4">
            <p className="text-xs text-muted">Scored Flows</p>
            <p className="mt-1 text-xl font-semibold text-ink">{summary.total_events}</p>
          </div>
          <div className="card p-4">
            <p className="text-xs text-muted">Malicious Detections</p>
            <p className="mt-1 text-xl font-semibold text-critical">{summary.malicious_events}</p>
          </div>
          <div className="card p-4">
            <p className="text-xs text-muted">Isolation Forest Anomalies</p>
            <p className="mt-1 text-xl font-semibold text-warning">{summary.anomaly_events}</p>
          </div>
          <div className="card p-4">
            <p className="text-xs text-muted">Normal Baseline</p>
            <p className="mt-1 text-xl font-semibold text-success">{summary.normal_events}</p>
          </div>
        </div>
      )}

      <div className="card flex flex-wrap items-center gap-3 p-4">
        <select
          className="input-field w-48"
          value={category}
          onChange={(e) => {
            setPage(1);
            setCategory(e.target.value);
          }}
        >
          <option value="">All Categories</option>
          <option value="DoS">DoS</option>
          <option value="DDoS">DDoS</option>
          <option value="Port Scanning">Port Scanning</option>
          <option value="Brute Force">Brute Force</option>
          <option value="Suspicious Traffic">Suspicious Traffic</option>
          <option value="Normal">Normal</option>
        </select>

        <select
          className="input-field w-40"
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <label className="flex items-center gap-2 text-xs font-medium text-ink">
          <input
            type="checkbox"
            checked={anomalyOnly}
            onChange={(e) => {
              setPage(1);
              setAnomalyOnly(e.target.checked);
            }}
          />
          Anomalies only
        </label>
      </div>

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-4 py-3 font-semibold">Timestamp</th>
                <th className="px-4 py-3 font-semibold">Source → Destination</th>
                <th className="px-4 py-3 font-semibold">Attack Category</th>
                <th className="px-4 py-3 font-semibold">Confidence</th>
                <th className="px-4 py-3 font-semibold">Anomaly Score</th>
                <th className="px-4 py-3 font-semibold">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {predictions.map((item) => (
                <tr key={item.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 text-muted whitespace-nowrap">
                    {new Date(item.predicted_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-ink">
                    {item.network_event?.source_ip} → {item.network_event?.destination_ip}:
                    {item.network_event?.destination_port}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={item.attack_category} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-20 rounded-full bg-slate-200">
                        <div
                          className="h-1.5 rounded-full bg-accent"
                          style={{ width: `${Math.round(item.confidence_score * 100)}%` }}
                        />
                      </div>
                      <span className="tabular-nums text-ink">
                        {(item.confidence_score * 100).toFixed(1)}%
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3 tabular-nums">
                    <span className={item.is_anomaly ? "font-semibold text-warning" : "text-muted"}>
                      {item.anomaly_score.toFixed(2)} {item.is_anomaly ? "(Anomaly)" : ""}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={item.severity} />
                  </td>
                </tr>
              ))}
              {predictions.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-muted">
                    No threat predictions recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <Pagination meta={meta} onPageChange={setPage} />
      </div>
    </div>
  );
}
