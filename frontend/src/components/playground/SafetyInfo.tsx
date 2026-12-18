import { ShieldCheck } from 'lucide-react'

/** Plain statements of how the playground behaves. The backend enforces all of it; nothing here is a guarantee of success. */
export default function SafetyInfo() {
  return (
    <section
      aria-label="Safety information"
      data-testid="safety-info"
      className="rounded-xl border border-brand-100 bg-brand-50/50 p-4 text-sm text-slate-700"
    >
      <h3 className="flex items-center gap-2 font-semibold text-slate-900">
        <ShieldCheck className="h-4 w-4 text-brand-600" aria-hidden="true" />
        How queries are handled
      </h3>
      <ul className="mt-2 list-disc space-y-1 pl-5">
        <li>Only a single read-only SELECT statement is accepted; read-only access is enforced on the server.</li>
        <li>Sensitive fields are masked automatically before any result reaches this page.</li>
        <li>What you may see is decided on the server by your role, the active masking policies and the risk floor (configured and adaptive). ALLOW policies never bypass a MASK floor.</li>
        <li>Unsupported or ambiguous SQL is rejected rather than guessed at, so a valid-looking query may still be refused.</li>
        <li>Every attempt is recorded in the audit log (who, when, which connection and the outcome; never the SQL or the values).</li>
      </ul>
    </section>
  )
}
