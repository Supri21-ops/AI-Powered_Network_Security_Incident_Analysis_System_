import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search } from "lucide-react";
import api from "../api/client";
import Pagination from "../components/Pagination";
import StatusBadge from "../components/StatusBadge";
import { useRealtime } from "../context/RealtimeContext";

export default function IncidentsPage() {
  const { lastTick } = useRealtime();
  const [incidents, setIncidents] = useState([]);
  const [meta, setMeta] = useState(null);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [search, setSearch] = useState("");

  const loadIncidents = useCallback(async () => {
    const params = { page, page_size: 15 };
    if (statusFilter) params.status = statusFilter;
    if (severityFilter) params.severity = severityFilter;
    if (search) params.search = search;
    const res = await api.get("/incidents", { params });
    setIncidents(res.data.items);
    setMeta(res.data.meta);
  }, [page, statusFilter, severityFilter, search]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents, lastTick]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Incident Management</h1>
        <p className="text-xs text-muted">
          Track, assign, investigate, and resolve correlated cybersecurity incidents
        </p>
      </div>

      <div className="card flex flex-wrap items-center gap-3 p-4">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted" />
          <input
            type="text"
            className="input-field pl-9"
            placeholder="Search incident code, IP, or category..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
        </div>
        <select
          className="input-field w-40"
          value={statusFilter}
          onChange={(e) => {
            setPage(1);
            setStatusFilter(e.target.value);
          }}
        >
          <option value="">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Investigating">Investigating</option>
          <option value="Contained">Contained</option>
          <option value="Resolved">Resolved</option>
        </select>
        <select
          className="input-field w-40"
          value={severityFilter}
          onChange={(e) => {
            setPage(1);
            setSeverityFilter(e.target.value);
          }}
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-4 py-3 font-semibold">Code</th>
                <th className="px-4 py-3 font-semibold">Title</th>
                <th className="px-4 py-3 font-semibold">Category</th>
                <th className="px-4 py-3 font-semibold">Source IP</th>
                <th className="px-4 py-3 font-semibold">Confidence</th>
                <th className="px-4 py-3 font-semibold">Severity</th>
                <th className="px-4 py-3 font-semibold">Status</th>
                <th className="px-4 py-3 font-semibold">Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {incidents.map((inc) => (
                <tr key={inc.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 font-mono font-semibold text-accent">
                    <Link to={`/incidents/${inc.id}`} className="hover:underline">
                      {inc.incident_code}
                    </Link>
                  </td>
                  <td className="px-4 py-3 text-ink font-medium">{inc.title}</td>
                  <td className="px-4 py-3 text-muted">{inc.attack_category}</td>
                  <td className="px-4 py-3 font-mono text-ink">{inc.source_ip}</td>
                  <td className="px-4 py-3 tabular-nums text-ink">
                    {(inc.confidence_score * 100).toFixed(1)}%
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={inc.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={inc.status} />
                  </td>
                  <td className="px-4 py-3 text-muted whitespace-nowrap">
                    {new Date(inc.detected_at).toLocaleString()}
                  </td>
                </tr>
              ))}
              {incidents.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-muted">
                    No incidents match the selected filters.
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
