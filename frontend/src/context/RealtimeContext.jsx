import { createContext, useContext, useEffect, useState } from "react";
import { io } from "socket.io-client";
import api from "../api/client";
import { useAuth } from "./AuthContext";

const RealtimeContext = createContext(null);

export function RealtimeProvider({ children }) {
  const { user } = useAuth();
  const [connected, setConnected] = useState(false);
  const [liveEvents, setLiveEvents] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [lastTick, setLastTick] = useState(0);

  const fetchNotifications = async () => {
    if (!user) return;
    try {
      const res = await api.get("/notifications?limit=20");
      setNotifications(res.data);
    } catch {
      // Ignore transient errors
    }
  };

  useEffect(() => {
    if (!user) {
      setConnected(false);
      return undefined;
    }

    fetchNotifications();
    const token = localStorage.getItem("access_token");
    const socketUrl = import.meta.env.VITE_SOCKET_URL || window.location.origin;

    const socket = io(socketUrl, {
      path: "/socket.io",
      transports: ["websocket", "polling"],
      auth: { token },
    });

    socket.on("connect", () => setConnected(true));
    socket.on("disconnect", () => setConnected(false));

    socket.on("network_event", (payload) => {
      setLiveEvents((prev) => [payload, ...prev].slice(0, 25));
      setLastTick(Date.now());
    });

    socket.on("threat_detected", () => {
      setLastTick(Date.now());
    });

    socket.on("critical_incident", () => {
      fetchNotifications();
      setLastTick(Date.now());
    });

    socket.on("incident_updated", () => {
      setLastTick(Date.now());
    });

    socket.on("dashboard_stats", () => {
      setLastTick(Date.now());
    });

    return () => {
      socket.disconnect();
    };
  }, [user]);

  const markAllRead = async () => {
    await api.post("/notifications/read-all");
    await fetchNotifications();
  };

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  return (
    <RealtimeContext.Provider
      value={{
        connected,
        liveEvents,
        notifications,
        unreadCount,
        lastTick,
        refreshNotifications: fetchNotifications,
        markAllRead,
      }}
    >
      {children}
    </RealtimeContext.Provider>
  );
}

export function useRealtime() {
  return useContext(RealtimeContext);
}
