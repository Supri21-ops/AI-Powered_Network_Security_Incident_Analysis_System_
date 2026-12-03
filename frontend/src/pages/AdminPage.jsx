import { useCallback, useEffect, useState } from "react";
import { RefreshCw, UserPlus } from "lucide-react";
import api from "../api/client";
import Pagination from "../components/Pagination";
import StatusBadge from "../components/StatusBadge";

export default function AdminPage() {
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [logs, setLogs] = useState([]);
  const [logsMeta, setLogsMeta] = useState(null);
  const [logsPage, setLogsPage] = useState(1);
  const [sysConfig, setSysConfig] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const [newUser, setNewUser] = useState({
    full_name: "",
    username: "",
    email: "",
    password: "",
    role_name: "Security Analyst",
  });

  const loadAll = useCallback(async () => {
    const [uRes, rRes, lRes, cRes] = await Promise.all([
      api.get("/users?page=1&page_size=50"),
      api.get("/users/roles"),
      api.get(`/audit-logs?page=${logsPage}&page_size=12`),
      api.get("/system/config"),
    ]);
    setUsers(uRes.data.items);
    setRoles(rRes.data);
    setLogs(lRes.data.items);
    setLogsMeta(lRes.data.meta);
    setSysConfig(cRes.data);
  }, [logsPage]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    await api.post("/users", newUser);
    setNewUser({ full_name: "", username: "", email: "", password: "", role_name: "Security Analyst" });
    setShowCreate(false);
    loadAll();
  };

  const toggleActive = async (user) => {
    await api.patch(`/users/${user.id}`, { is_active: !user.is_active });
    loadAll();
  };

  const handleReloadModels = async () => {
    await api.post("/threats/models/reload");
    loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">User & System Administration</h1>
          <p className="text-xs text-muted">
            Manage RBAC users, review security audit logs, and inspect platform runtime configuration
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={handleReloadModels} className="btn-secondary">
            <RefreshCw className="h-4 w-4" /> Reload ML Models
          </button>
          <button type="button" onClick={() => setShowCreate((v) => !v)} className="btn-primary">
            <UserPlus className="h-4 w-4" /> Add User
          </button>
        </div>
      </div>

      {showCreate && (
        <form onSubmit={handleCreateUser} className="card grid grid-cols-1 gap-3 p-5 md:grid-cols-5">
          <input
            className="input-field"
            placeholder="Full Name"
            required
            value={newUser.full_name}
            onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
          />
          <input
            className="input-field"
            placeholder="Username"
            required
            value={newUser.username}
            onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
          />
          <input
            className="input-field"
            type="email"
            placeholder="Email"
            required
            value={newUser.email}
            onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
          />
          <input
            className="input-field"
            type="password"
            placeholder="Password (min 8 chars)"
            required
            minLength={8}
            value={newUser.password}
            onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
          />
          <div className="flex gap-2">
            <select
              className="input-field"
              value={newUser.role_name}
              onChange={(e) => setNewUser({ ...newUser, role_name: e.target.value })}
            >
              {roles.map((r) => (
                <option key={r.id} value={r.name}>
                  {r.name}
                </option>
              ))}
            </select>
            <button type="submit" className="btn-primary">
              Save
            </button>
          </div>
        </form>
      )}

      {/* System Configuration */}
      {sysConfig && (
        <div className="card p-5">
          <h2 className="text-sm font-semibold text-ink mb-3">System Configuration</h2>
          <div className="grid grid-cols-2 gap-4 text-xs sm:grid-cols-4">
            <div>
              <p className="text-muted">Environment</p>
              <p className="font-medium text-ink mt-0.5">{sysConfig.environment}</p>
            </div>
            <div>
              <p className="text-muted">Database Backend</p>
              <p className="font-medium text-ink mt-0.5 uppercase">{sysConfig.database_backend}</p>
            </div>
            <div>
              <p className="text-muted">Redis Status</p>
              <p className="font-medium text-ink mt-0.5">{sysConfig.redis_status}</p>
            </div>
            <div>
              <p className="text-muted">AI Analysis Mode</p>
              <p className="font-medium text-ink mt-0.5">{sysConfig.llm_mode}</p>
            </div>
          </div>
        </div>
      )}

      {/* Users Table */}
      <div className="card overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-3">
          <h2 className="text-sm font-semibold text-ink">Users & Roles</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-4 py-3 font-semibold">Username</th>
                <th className="px-4 py-3 font-semibold">Full Name</th>
                <th className="px-4 py-3 font-semibold">Email</th>
                <th className="px-4 py-3 font-semibold">Role</th>
                <th className="px-4 py-3 font-semibold">Status</th>
                <th className="px-4 py-3 font-semibold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="px-4 py-3 font-medium text-ink">{u.username}</td>
                  <td className="px-4 py-3 text-ink">{u.full_name}</td>
                  <td className="px-4 py-3 text-muted">{u.email}</td>
                  <td className="px-4 py-3 text-ink">{u.role.name}</td>
                  <td className="px-4 py-3">
                    <StatusBadge value={u.is_active ? "Active" : "Inactive"} />
                  </td>
                  <td className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => toggleActive(u)}
                      className="text-accent hover:underline"
                    >
                      {u.is_active ? "Deactivate" : "Activate"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit Logs */}
      <div className="card overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-3">
          <h2 className="text-sm font-semibold text-ink">Audit Logs</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-muted uppercase">
              <tr>
                <th className="px-4 py-3 font-semibold">Timestamp</th>
                <th className="px-4 py-3 font-semibold">Actor</th>
                <th className="px-4 py-3 font-semibold">Action</th>
                <th className="px-4 py-3 font-semibold">Resource</th>
                <th className="px-4 py-3 font-semibold">Status</th>
                <th className="px-4 py-3 font-semibold">IP Address</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.map((log) => (
                <tr key={log.id}>
                  <td className="px-4 py-3 text-muted whitespace-nowrap">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 font-medium text-ink">{log.actor_username || "system"}</td>
                  <td className="px-4 py-3 font-mono text-ink">{log.action}</td>
                  <td className="px-4 py-3 text-muted">
                    {log.resource_type} {log.resource_id ? `#${log.resource_id}` : ""}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={log.status === "success" ? "Active" : "Critical"} />
                  </td>
                  <td className="px-4 py-3 font-mono text-muted">{log.ip_address || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <Pagination meta={logsMeta} onPageChange={setLogsPage} />
      </div>
    </div>
  );
}
