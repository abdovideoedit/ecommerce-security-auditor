const styles: Record<string, string> = {
  active: "bg-low/20 text-emerald-300 border-low/40",
  expired: "bg-medium/20 text-amber-300 border-medium/40",
  revoked: "bg-critical/20 text-red-300 border-critical/40",
  success: "bg-low/20 text-emerald-300 border-low/40",
  denied: "bg-critical/20 text-red-300 border-critical/40",
  failure: "bg-critical/20 text-red-300 border-critical/40",
};

export function Badge({ value }: { value: string }) {
  const cls = styles[value] ?? "bg-info/20 text-slate-300 border-info/40";
  return (
    <span className={`inline-flex rounded-md border px-2 py-0.5 text-xs ${cls}`}>{value}</span>
  );
}
