import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useRealtime } from "../context/RealtimeContext";

export default function Layout() {
  const { user, isAdmin, logout } = useAuth();
  const { connected, notifications, unreadCount, markAllRead } = useRealtime();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const navigate = useNavigate();

  const navItems = [
    { to: "/", label: "Security Dashboard", icon: LayoutDashboard, end: true },
    { to: "/traffic", label: "Network Traffic", icon: Activity },
    { to: "/threats", label: "Threat Detection", icon: ShieldAlert },
    { to: "/incidents", label: "Incident Management", icon: AlertTriangle },
    { to: "/analysis", label: "AI Incident Analysis", icon: FileSearch },
    { to: "/analytics", label: "Analytics & Reports", icon: BarChart3 },
  ];

  if (isAdmin) {
    navItems.push({ to: "/admin", label: "Administration", icon: Settings });
  }

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 flex w-64 flex-col bg-sidebar text-slate-200 transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-700/70 px-5">
          <div className="flex items-center gap-2.5">
            <Shield className="h-6 w-6 text-accent" />
            <div>
              <p className="text-sm font-semibold text-white tracking-tight">NetSec AI</p>
              <p className="text-[11px] text-slate-400">Incident Analysis SOC</p>
            </div>
          </div>
          <button
            type="button"
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-accent text-white"
                      : "text-slate-300 hover:bg-slate-800 hover:text-white"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-slate-700/70 p-4">
          <div className="mb-3">
            <p className="text-xs font-medium text-white truncate">{user?.full_name}</p>
            <p className="text-[11px] text-slate-400 truncate">
              {user?.role?.name} · {user?.username}
            </p>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center justify-center gap-2 rounded-md border border-slate-600 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-200 bg-surface px-4 lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-md p-1.5 text-muted hover:bg-slate-100 lg:hidden"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-xs font-medium text-muted">
              <span
                className={`h-2 w-2 rounded-full ${
                  connected ? "bg-success" : "bg-warning"
                }`}
              />
              <span>{connected ? "Real-Time Telemetry Connected" : "Connecting Stream..."}</span>
            </div>
          </div>

          <div className="relative">
            <button
              type="button"
              onClick={() => setNotifOpen((prev) => !prev)}
              className="relative rounded-md border border-slate-200 p-2 text-muted hover:bg-slate-50 hover:text-ink"
              aria-label="Notifications"
            >
              <Bell className="h-4 w-4" />
              {unreadCount > 0 && (
                <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-critical px-1 text-[10px] font-semibold text-white">
                  {unreadCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="absolute right-0 mt-2 w-80 rounded-lg border border-slate-200 bg-surface shadow-lg z-40">
                <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5">
                  <span className="text-xs font-semibold text-ink">Security Alerts</span>
                  <button
                    type="button"
                    onClick={markAllRead}
                    className="text-xs font-medium text-accent hover:underline"
                  >
                    Mark all read
                  </button>
                </div>
                <div className="max-h-72 overflow-y-auto divide-y divide-slate-100">
                  {notifications.length === 0 ? (
                    <p className="p-4 text-xs text-muted">No recent alerts.</p>
                  ) : (
                    notifications.slice(0, 8).map((item) => (
                      <div
                        key={item.id}
                        className={`px-4 py-2.5 text-xs ${item.is_read ? "bg-white" : "bg-blue-50/40"}`}
                      >
                        <p className="font-semibold text-ink">{item.title}</p>
                        <p className="mt-0.5 text-muted">{item.message}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
