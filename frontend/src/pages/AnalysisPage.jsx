import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CheckSquare, Download, RefreshCw, Square } from "lucide-react";
import api from "../api/client";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";

export default function AnalysisPage() {
  const { isAnalystOrAdmin } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(searchParams.get("incidentId") || "");
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.get("/incidents?page=1&page_size=50").then((res) => {
      const list = res.data.items || [];
      setIncidents(list);
      if (!selectedId && list.length > 0) {
        setSelectedId(String(list[0].id));
      }
    });
  }, []);

  const loadAnalysis = useCallback(async (incId) => {
    if (!incId) return;
    setLoading(true);
    try {
      const res = await api.get(`/incidents/${incId}/analysis`);
      setAnalysis(res.data);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) {
      setSearchParams({ incidentId: selectedId });
      loadAnalysis(selectedId);
    }
  }, [selectedId, loadAnalysis, setSearchParams]);

  const handleToggleStep = async (idx, currentVal) => {
    if (!isAnalystOrAdmin) return;
    const res = await api.patch(`/incidents/${selectedId}/analysis/checklist`, {
      step_index: idx,
      completed: !currentVal,
    });
    setAnalysis(res.data);
  };

  const handleExportPdf = async () => {
    const res = await api.get(`/incidents/${selectedId}/report/pdf`, { responseType: "blob" });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement("a");
    a.href = url;
    a.download = `incident-${selectedId}-ai-report.pdf`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">AI Incident Analysis</h1>
          <p className="text-xs text-muted">
            Evidence-grounded incident reports separating verified network facts from ML inferences
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            className="input-field w-72"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.incident_code} — {inc.attack_category} ({inc.severity})
              </option>
            ))}
          </select>
          {selectedId && (
            <>
              <button type="button" onClick={handleExportPdf} className="btn-secondary">
                <Download className="h-4 w-4" /> Export PDF
              </button>
              {isAnalystOrAdmin && (
                <button
                  type="button"
                  onClick={() => api.post(`/incidents/${selectedId}/analysis?force_regenerate=true`).then((r) => setAnalysis(r.data))}
                  className="btn-primary"
                >
                  <RefreshCw className="h-4 w-4" /> Regenerate
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {loading && <p className="text-sm text-muted">Generating structured analysis...</p>}

      {!loading && !analysis && (
        <div className="card p-8 text-center text-sm text-muted">
          No incidents available yet. Detect or simulate malicious traffic first.
        </div>
      )}

      {!loading && analysis && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-5 lg:col-span-2">
            <div className="card p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <h2 className="text-sm font-semibold text-ink">Structured Incident Report</h2>
                <StatusBadge value={analysis.analysis_source === "llm" ? "Active" : "Investigating"} />
              </div>

              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">1. Incident Summary</h3>
                <p className="mt-1 text-sm text-ink leading-relaxed">{analysis.incident_summary}</p>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">2. Threat Classification (ML Inference)</h3>
                <p className="mt-1 text-sm text-ink leading-relaxed">{analysis.threat_classification}</p>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">3. Risk Assessment</h3>
                <p className="mt-1 text-sm text-ink leading-relaxed">{analysis.risk_assessment}</p>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">4. Detection Evidence (Verified Facts)</h3>
                <ul className="mt-1 list-disc pl-5 space-y-1 text-sm text-ink">
                  {analysis.detection_evidence.map((ev, i) => (
                    <li key={i}>{ev}</li>
                  ))}
                </ul>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">5. Possible Impact</h3>
                <p className="mt-1 text-sm text-ink leading-relaxed">{analysis.possible_impact}</p>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">6. Recommended Response</h3>
                <ul className="mt-1 list-disc pl-5 space-y-1 text-sm text-ink">
                  {analysis.recommended_response.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </section>
              <section>
                <h3 className="text-xs font-semibold uppercase text-muted">7. Prevention Strategies</h3>
                <ul className="mt-1 list-disc pl-5 space-y-1 text-sm text-ink">
                  {analysis.prevention_strategies.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </section>
            </div>
          </div>

          <div className="space-y-5">
            <div className="card p-5 space-y-3">
              <h2 className="text-sm font-semibold text-ink">Investigation Checklist</h2>
              <div className="space-y-2">
                {analysis.investigation_checklist.map((item, idx) => (
                  <button
                    key={idx}
                    type="button"
                    disabled={!isAnalystOrAdmin}
                    onClick={() => handleToggleStep(idx, item.completed)}
                    className="flex w-full items-start gap-2.5 rounded-md border border-slate-200 p-2.5 text-left text-xs hover:bg-slate-50"
                  >
                    {item.completed ? (
                      <CheckSquare className="h-4 w-4 shrink-0 text-success" />
                    ) : (
                      <Square className="h-4 w-4 shrink-0 text-muted" />
                    )}
                    <span className={item.completed ? "line-through text-muted" : "text-ink"}>
                      {item.step}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="card p-5 space-y-3">
              <h2 className="text-sm font-semibold text-ink">Verified Telemetry Facts</h2>
              <dl className="space-y-1.5 text-xs">
                {Object.entries(analysis.verified_facts || {}).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-2 border-b border-slate-100 py-1">
                    <dt className="text-muted">{k}</dt>
                    <dd className="font-mono text-ink text-right">{String(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
