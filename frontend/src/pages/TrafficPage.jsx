import { useCallback, useEffect, useState } from "react";
import { Play, Plus, Search } from "lucide-react";
import api from "../api/client";
import Pagination from "../components/Pagination";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useRealtime } from "../context/RealtimeContext";

export default function TrafficPage() {
  const { isAnalystOrAdmin } = useAuth();
  const { lastTick } = useRealtime();
  const [events, setEvents] = useState([]);
  const [meta, setMeta] = useState(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("");
  const [maliciousOnly, setMaliciousOnly] = useState("");
  const [showIngest, setShowIngest] = useState(false);
  const [form, setForm] = useState({
    source_ip: "192.0.2.44",
    destination_ip: "10.0.20.10",
    source_port: 51200,
    destination_port: 22,
    protocol: "SSH",
    packet_count: 28,
    byte_count: 3900,
    duration_ms: 420,
    tcp_flags: "SYN,ACK,PSH,RST",
  });

  const loadEvents = useCallback(async () => {
    const params = { page, page_size: 15 };
    if (search) params.search = search;
    if (protocol) params.protocol = protocol;
    if (maliciousOnly !== "") params.is_malicious = maliciousOnly === "true";
    const res = await api.get("/traffic/events", { params });
    setEvents(res.data.items);
    setMeta(res.data.meta);
  }, [page, search, protocol, maliciousOnly]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents, lastTick]);

  const handleSimulate = async () => {
    await api.post("/traffic/simulate", { count: 12, malicious_ratio: 0.4 });
    loadEvents();
  };

  const handleIngest = async (e) => {
    e.preventDefault();
    await api.post("/traffic/ingest", {
      ...form,
      source_port: Number(form.source_port),
      destination_port: Number(form.destination_port),
      packet_count: Number(form.packet_count),
      byte_count: Number(form.byte_count),
      duration_ms: Number(form.duration_ms),
      ingestion_source: "api",
    });
    setShowIngest(false);
    loadEvents();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">Network Traffic Monitoring</h1>
          <p className="text-xs text-muted">
            Real-time ingested network flows with protocol, packet/byte statistics, and ML classification
          </p>
        </div>
        {isAnalystOrAdmin && (
          <div className="flex gap-2">
            <button type="button" onClick={() => setShowIngest((v) => !v)} className="btn-secondary">
              <Plus className="h-3.5 w-3.5" /> Ingest Event
            </button>
            <button type="button" onClick={handleSimulate} className="btn-primary">
              <Play className="h-3.5 w-3.5" /> Simulate Traffic
            </button>
          </div>
        )}
      </div>

      {showIngest && (
        <form onSubmit={handleIngest} className="card grid grid-cols-2 gap-3 p-5 md:grid-cols-5">
          <input
            className="input-field"
            placeholder="Source IP"
            value={form.source_ip}
            onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
            required
          />
          <input
            className="input-field"
            placeholder="Destination IP"
            value={form.destination_ip}
            onChange={(e) => setForm({ ...form, destination_ip: e.target.value })}
            required
          />
          <input
            className="input-field"
            type="number"
            placeholder="Dst Port"
            value={form.destination_port}
            onChange={(e) => setForm({ ...form, destination_port: e.target.value })}
            required
          />
          <input
            className="input-field"
            placeholder="Protocol"
            value={form.protocol}
            onChange={(e) => setForm({ ...form, protocol: e.target.value })}
            required
          />
          <input
            className="input-field"
            type="number"
            placeholder="Packets"
            value={form.packet_count}
            onChange={(e) => setForm({ ...form, packet_count: e.target.value })}
            required
          />
          <input
            className="input-field"
            type="number"
            placeholder="Bytes"
            value={form.byte_count}
            onChange={(e) => setForm({ ...form, byte_count: e.target.value })}
            required
          />
          <input
            className="input-field"
            type="number"
            placeholder="Duration (ms)"
            value={form.duration_ms}
            onChange={(e) => setForm({ ...form, duration_ms: e.target.value })}
            required
          />
          <input
            className="input-field"
            placeholder="TCP Flags"
            value={form.tcp_flags}
            onChange={(e) => setForm({ ...form, tcp_flags: e.target.value })}
          />
          <button type="submit" className="btn-primary col-span-2 md:col-span-2">
            Submit & Classify Flow
          </button>
        </form>
      )}

      {/* Filters */}
      <div className="card flex flex-wrap items-center gap-3 p-4">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted" />
          <input
            type="text"
            className="input-field pl-9"
            placeholder="Search source IP, destination IP, protocol..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
        </div>
        <select
          className="input-field w-40"
          value={protocol}
          onChange={(e) => {
            setPage(1);
            setProtocol(e.target.value);
          }}
        >
          <option value="">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="HTTPS">HTTPS</option>
          <option value="HTTP">HTTP</option>
          <option value="SSH">SSH</option>
          <option value="DNS">DNS</option>
          <option value="ICMP">ICMP</option>
        </select>
        <select
          className="input-field w-44"
          value={maliciousOnly}
          onChange={(e) => {
            setPage(1);
            setMaliciousOnly(e.target.value);
          }}
        >
          <option value="">All Classifications</option>
          <option value="true">Malicious Only</option>
          <option value="false">Normal Only</option>
        </select>
      </div>

      {/* Traffic Table */}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-4 py-3 font-semibold">Timestamp</th>
                <th className="px-4 py-3 font-semibold">Source</th>
                <th className="px-4 py-3 font-semibold">Destination</th>
                <th className="px-4 py-3 font-semibold">Protocol</th>
                <th className="px-4 py-3 font-semibold">Packets</th>
                <th className="px-4 py-3 font-semibold">Bytes</th>
                <th className="px-4 py-3 font-semibold">Classification</th>
                <th className="px-4 py-3 font-semibold">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 text-muted whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-ink">
                    {ev.source_ip}:{ev.source_port}
                  </td>
                  <td className="px-4 py-3 font-mono text-ink">
                    {ev.destination_ip}:{ev.destination_port}
                  </td>
                  <td className="px-4 py-3 font-medium text-ink">{ev.protocol}</td>
                  <td className="px-4 py-3 tabular-nums text-ink">{ev.packet_count}</td>
                  <td className="px-4 py-3 tabular-nums text-ink">{ev.byte_count.toLocaleString()}</td>
                  <td className="px-4 py-3">
                    <StatusBadge value={ev.prediction?.attack_category || "Pending"} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={ev.prediction?.severity || "Low"} />
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-muted">
                    No network events found matching your filters.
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
