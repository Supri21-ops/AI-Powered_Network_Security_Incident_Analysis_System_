import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Download, Sparkles } from "lucide-react";
import api from "../api/client";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";

const STATUS_OPTIONS = ["Open", "Investigating", "Contained", "Resolved"];

export default function IncidentDetailPage() {
  const { id } = useParams();
  const { isAnalystOrAdmin, isAdmin } = useAuth();
  const [incident, setIncident] = useState(null);
  const [users, setUsers] = useState([]);
  const [analystId, setAnalystId] = useState("");
  const [noteText, setNoteText] = useState("");
  const [busy, setBusy] = useState(false);

  const loadIncident = useCallback(async () => {
    const res = await api.get(`/incidents/${id}`);
    setIncident(res.data);
  }, [id]);

  useEffect(() => {
    loadIncident();
    if (isAdmin) {
      api.get("/users?page=1&page_size=50").then((res) => setUsers(res.data.items)).catch(() => {});
    }
  }, [loadIncident, isAdmin]);

  const handleStatusChange = async (newStatus) => {
    setBusy(true);
    try {
      await api.patch(`/incidents/${id}/status`, { status: newStatus });
      await loadIncident();
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteText.trim()) return;
    await api.post(`/incidents/${id}/notes`, { note: noteText });
    setNoteText("");
    await loadIncident();
  };

  const handleAssign = async (e) => {
    e.preventDefault();
    if (!analystId) return;
    await api.post(`/incidents/${id}/assign`, { analyst_id: Number(analystId) });
    await loadIncident();
  };

  const handleGenerateAnalysis = async () => {
    setBusy(true);
    try {
      await api.post(`/incidents/${id}/analysis?force_regenerate=true`);
      await loadIncident();
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadPdf = async () => {
    const res = await api.get(`/incidents/${id}/report/pdf`, { responseType: "blob" });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${incident.incident_code}-report.pdf`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  if (!incident) {
    return <p className="text-sm text-muted">Loading incident details...</p>;
  }

  const activeAssignment = incident.assignments?.find((a) => a.is_active);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link to="/incidents" className="btn-secondary px-2.5 py-1.5">
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-semibold text-ink">{incident.incident_code}</h1>
              <StatusBadge value={incident.severity} />
              <StatusBadge value={incident.status} />
            </div>
            <p className="text-xs text-muted mt-0.5">{incident.title}</p>
          </div>
        </div>

        <div className="flex gap-2">
          <button type="button" onClick={handleDownloadPdf} className="btn-secondary">
            <Download className="h-4 w-4" /> Export PDF
          </button>
          {isAnalystOrAdmin && (
            <button
              type="button"
              onClick={handleGenerateAnalysis}
              disabled={busy}
              className="btn-primary"
            >
              <Sparkles className="h-4 w-4" />
              {incident.analysis ? "Refresh AI Analysis" : "Generate AI Analysis"}
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Left Details */}
        <div className="space-y-6 lg:col-span-2">
          <div className="card p-5 space-y-3">
            <h2 className="text-sm font-semibold text-ink">Incident Summary & Telemetry</h2>
            <p className="text-sm text-ink leading-relaxed">{incident.description}</p>
            <div className="grid grid-cols-2 gap-4 pt-2 border-t border-slate-100 text-xs sm:grid-cols-4">
              <div>
                <p className="text-muted">Source IP</p>
                <p className="font-mono font-medium text-ink mt-0.5">{incident.source_ip}</p>
              </div>
              <div>
                <p className="text-muted">Destination IP</p>
                <p className="font-mono font-medium text-ink mt-0.5">
                  {incident.destination_ip || "N/A"}
                </p>
              </div>
              <div>
                <p className="text-muted">Attack Category</p>
                <p className="font-medium text-ink mt-0.5">{incident.attack_category}</p>
              </div>
              <div>
                <p className="text-muted">ML Confidence</p>
                <p className="font-medium text-ink mt-0.5">
                  {(incident.confidence_score * 100).toFixed(1)}%
                </p>
              </div>
            </div>
          </div>

          {/* Investigation Notes */}
          <div className="card p-5 space-y-4">
            <h2 className="text-sm font-semibold text-ink">Investigation Timeline & Notes</h2>
            <div className="space-y-3 max-h-72 overflow-y-auto">
              {incident.investigation_notes?.map((entry, idx) => (
                <div key={idx} className="rounded-md border border-slate-200 bg-slate-50/70 p-3 text-xs">
                  <div className="flex justify-between text-muted">
                    <span className="font-semibold text-ink">{entry.author}</span>
                    <span>{new Date(entry.timestamp).toLocaleString()}</span>
                  </div>
                  <p className="mt-1 text-ink">{entry.note}</p>
                </div>
              ))}
            </div>
            {isAnalystOrAdmin && (
              <form onSubmit={handleAddNote} className="flex gap-2">
                <input
                  type="text"
                  className="input-field flex-1"
                  placeholder="Add investigation finding or containment note..."
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                />
                <button type="submit" className="btn-primary">
                  Add Note
                </button>
              </form>
            )}
          </div>
        </div>

        {/* Right Controls */}
        <div className="space-y-6">
          <div className="card p-5 space-y-3">
            <h2 className="text-sm font-semibold text-ink">Incident Lifecycle</h2>
            <div className="grid grid-cols-2 gap-2">
              {STATUS_OPTIONS.map((st) => (
                <button
                  key={st}
                  type="button"
                  disabled={!isAnalystOrAdmin || busy || incident.status === st}
                  onClick={() => handleStatusChange(st)}
                  className={`rounded-md border px-3 py-2 text-xs font-medium transition-colors ${
                    incident.status === st
                      ? "border-accent bg-blue-50 text-accent"
                      : "border-slate-200 bg-white text-ink hover:bg-slate-50 disabled:opacity-50"
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className="card p-5 space-y-3">
            <h2 className="text-sm font-semibold text-ink">Analyst Assignment</h2>
            <p className="text-xs text-muted">
              Current Owner:{" "}
              <strong className="text-ink">
                {activeAssignment ? `User #${activeAssignment.analyst_id}` : "Unassigned"}
              </strong>
            </p>
            {isAdmin && users.length > 0 && (
              <form onSubmit={handleAssign} className="space-y-2">
                <select
                  className="input-field"
                  value={analystId}
                  onChange={(e) => setAnalystId(e.target.value)}
                >
                  <option value="">Select Analyst...</option>
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} ({u.role.name})
                    </option>
                  ))}
                </select>
                <button type="submit" className="btn-secondary w-full">
                  Assign Analyst
                </button>
              </form>
            )}
            {incident.analysis && (
              <Link to={`/analysis?incidentId=${incident.id}`} className="btn-primary w-full">
                View Full AI Report
              </Link>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
