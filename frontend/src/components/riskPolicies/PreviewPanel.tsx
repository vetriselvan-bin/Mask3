import { useState } from 'react'
import { FlaskConical, Loader2 } from 'lucide-react'
import PolicyErrorNotice from '../policies/PolicyErrorNotice'
import { LevelBadge } from './Badges'
import ThresholdRanges from './ThresholdRanges'
import {
  describeRiskError,
  previewRiskPolicy,
  type PreviewResult,
  type RiskPolicy,
  type SignalCatalogue,
} from '../../lib/riskPolicies'
import type { DescribedError } from '../../lib/policyErrors'

/**
 * "What would this policy do?" The score and level are computed by the BACKEND with the same rule the risk engine uses.
 * The browser only sends which signals to assume and displays the answer; nothing is stored or executed.
 */
export default function PreviewPanel({ policy, catalogue, onAuthFailure }: { policy: RiskPolicy; catalogue: SignalCatalogue; onAuthFailure: () => void }) {
  const [selected, setSelected] = useState<string[]>([])
  const [result, setResult] = useState<PreviewResult | null>(null)
  const [error, setError] = useState<DescribedError | null>(null)
  const [running, setRunning] = useState(false)

  const toggle = (signal: string) => {
    setResult(null)
    setSelected((s) => (s.includes(signal) ? s.filter((x) => x !== signal) : [...s, signal]))
  }

  const run = async () => {
    setRunning(true)
    setError(null)
    try {
      setResult(await previewRiskPolicy(policy.id, selected))
    } catch (err) {
      setResult(null)
      const described = describeRiskError(err)
      setError(described)
      if (described.kind === 'unauthenticated' || described.kind === 'forbidden') onAuthFailure()
    } finally {
      setRunning(false)
    }
  }

  return (
    <section aria-label="Preview" data-testid="preview-panel" className="space-y-3 rounded-xl border border-violet-200 bg-violet-50/40 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <FlaskConical className="h-4 w-4 text-violet-700" aria-hidden="true" />
          Preview with {policy.policy_version}
        </h4>
        <span className="rounded bg-violet-700 px-2 py-0.5 text-xs font-bold tracking-wide text-white">SIMULATION ONLY</span>
      </div>
      <fieldset>
        <legend className="text-xs text-slate-600">Assume these signals fired once in the 24-hour window:</legend>
        <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
          {catalogue.signals.map((s) => (
            <label key={s.signal} className="flex items-center gap-1.5 text-sm text-slate-800">
              <input type="checkbox" checked={selected.includes(s.signal)} onChange={() => toggle(s.signal)} />
              {s.signal}
            </label>
          ))}
        </div>
      </fieldset>
      <button type="button" onClick={run} disabled={running} className="inline-flex items-center gap-2 rounded-lg bg-violet-700 px-3 py-1.5 text-sm font-semibold text-white hover:bg-violet-800 disabled:opacity-60">
        {running && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
        Run simulation
      </button>
      {error && <PolicyErrorNotice error={error} />}
      {result && (
        <div data-testid="preview-result" className="space-y-3">
          <p className="text-sm text-violet-900">{result.notice}</p>
          <p className="flex items-center gap-2 text-sm text-slate-800">
            Simulated score <strong data-testid="preview-score">{result.score}</strong> → <LevelBadge level={result.level} />
            <span className="text-xs text-slate-500">({result.policy_version}, {result.policy_status})</span>
          </p>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500">
              <tr>
                <th className="py-1 pr-2 font-medium">Signal</th>
                <th className="py-1 pr-2 font-medium">Weight</th>
                <th className="py-1 pr-2 font-medium">Contribution</th>
              </tr>
            </thead>
            <tbody>
              {result.contributions.map((c) => (
                <tr key={c.signal} className="border-t border-violet-100">
                  <td className="py-1 pr-2 font-mono">{c.signal}</td>
                  <td className="py-1 pr-2">{c.weight}</td>
                  <td className="py-1 pr-2">
                    {c.contribution}
                    {c.triggered && !c.evaluated && <span className="ml-1 text-amber-700">(not evaluated by the engine yet)</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <ThresholdRanges thresholds={result.thresholds} />
          {result.warnings.length > 0 && (
            <ul className="list-disc pl-5 text-xs text-amber-800">
              {result.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}
