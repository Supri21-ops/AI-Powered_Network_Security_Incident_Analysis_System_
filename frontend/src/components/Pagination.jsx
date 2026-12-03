export default function Pagination({ meta, onPageChange }) {
  if (!meta) return null;
  const { page, total_pages, total_items } = meta;

  return (
    <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs text-muted">
      <span>
        Page <strong className="text-ink">{page}</strong> of{" "}
        <strong className="text-ink">{total_pages}</strong> ({total_items} total records)
      </span>
      <div className="flex gap-2">
        <button
          type="button"
          className="btn-secondary py-1 px-2.5 text-xs"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn-secondary py-1 px-2.5 text-xs"
          disabled={page >= total_pages}
          onClick={() => onPageChange(page + 1)}
        >
          Next
        </button>
      </div>
    </div>
  );
}
