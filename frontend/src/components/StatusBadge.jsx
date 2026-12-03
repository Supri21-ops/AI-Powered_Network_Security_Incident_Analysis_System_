const STYLE_MAP = {
  Low: "bg-slate-100 text-slate-700 border-slate-200",
  Medium: "bg-amber-50 text-amber-800 border-amber-200",
  High: "bg-orange-50 text-orange-800 border-orange-200",
  Critical: "bg-red-50 text-critical border-red-200",
  Normal: "bg-emerald-50 text-success border-emerald-200",
  Open: "bg-red-50 text-critical border-red-200",
  Investigating: "bg-blue-50 text-accent border-blue-200",
  Contained: "bg-amber-50 text-warning border-amber-200",
  Resolved: "bg-emerald-50 text-success border-emerald-200",
  Malicious: "bg-red-50 text-critical border-red-200",
  Active: "bg-emerald-50 text-success border-emerald-200",
  Inactive: "bg-slate-100 text-slate-600 border-slate-200",
};

export default function StatusBadge({ value }) {
  const classes = STYLE_MAP[value] || "bg-slate-100 text-ink border-slate-200";
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${classes}`}>
      {value}
    </span>
  );
}
