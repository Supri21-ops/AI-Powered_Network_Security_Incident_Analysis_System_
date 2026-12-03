import { useState } from "react";
import { Link } from "react-router-dom";
import api from "../api/client";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [step, setStep] = useState("request");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const handleRequest = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    try {
      const res = await api.post("/auth/forgot-password", { email });
      setMessage(res.data.message);
      if (res.data.reset_token_preview) {
        setToken(res.data.reset_token_preview);
      }
      setStep("reset");
    } catch (err) {
      setError(err.response?.data?.error?.message || "Unable to issue reset request");
    }
  };

  const handleReset = async (e) => {
    e.preventDefault();
    setError("");
    try {
      const res = await api.post("/auth/reset-password", { token, new_password: newPassword });
      setMessage(res.data.message);
      setStep("done");
    } catch (err) {
      setError(err.response?.data?.error?.message || "Password reset failed");
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4">
      <div className="card w-full max-w-md p-8">
        <h1 className="text-lg font-semibold text-ink">Password Recovery</h1>
        <p className="mt-1 mb-5 text-xs text-muted">
          Request a signed recovery token and set a new password.
        </p>

        {message && (
          <div className="mb-4 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-success">
            {message}
          </div>
        )}
        {error && (
          <div className="mb-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-critical">
            {error}
          </div>
        )}

        {step === "request" && (
          <form onSubmit={handleRequest} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink">Account Email</label>
              <input
                type="email"
                required
                className="input-field"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <button type="submit" className="btn-primary w-full">
              Request Reset Token
            </button>
          </form>
        )}

        {step === "reset" && (
          <form onSubmit={handleReset} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink">Reset Token</label>
              <input
                type="text"
                required
                className="input-field"
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink">New Password</label>
              <input
                type="password"
                required
                minLength={8}
                className="input-field"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
            <button type="submit" className="btn-primary w-full">
              Update Password
            </button>
          </form>
        )}

        <p className="mt-5 text-center text-xs">
          <Link to="/login" className="text-accent hover:underline">
            Return to Sign In
          </Link>
        </p>
      </div>
    </div>
  );
}
