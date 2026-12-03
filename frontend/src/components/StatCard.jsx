export default function StatCard({ title, value, subtitle, icon: Icon, tone = "default" }) {
  const toneBorder = {
    default: "border-slate-200",
    accent: "border-l-4 border-l-accent",
    success: "border-l-4 border-l-success",
    warning: "border-l-4 border-l-warning",
    critical: "border-l-4 border-l-critical",
  }[tone];

  return (
    <div className={`card p-5 ${toneBorder}`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-muted">{title}</p>
          <p className="mt-2 text-2xl font-semibold text-ink tabular-nums">{value}</p>
          {subtitle && <p className="mt-1 text-xs text-muted">{subtitle}</p>}
        </div>
        {Icon && (
          <div className="rounded-md bg-slate-100 p-2 text-muted">
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  );
}
