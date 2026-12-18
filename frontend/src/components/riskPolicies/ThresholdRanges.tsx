import type { RiskLevelName, Thresholds } from '../../lib/riskPolicies'

const COLOURS: Record<RiskLevelName, string> = { LOW: 'bg-emerald-500', MEDIUM: 'bg-amber-500', HIGH: 'bg-red-500' }

/** The three score ranges drawn to scale. Only a picture of numbers the backend (or the form) supplied. */
export default function ThresholdRanges({ thresholds }: { thresholds: Thresholds }) {
  const bands: { level: RiskLevelName; from: number; to: number }[] = [
    { level: 'LOW', from: thresholds.low_min, to: thresholds.low_max },
    { level: 'MEDIUM', from: thresholds.medium_min, to: thresholds.medium_max },
    { level: 'HIGH', from: thresholds.high_min, to: thresholds.high_max },
  ]
  const span = thresholds.high_max - thresholds.low_min + 1
  const label = bands.map((b) => `${b.level} ${b.from} to ${b.to}`).join(', ')
  return (
    <div data-testid="threshold-ranges">
      <div role="img" aria-label={`Risk level ranges: ${label}`} className="flex h-4 w-full overflow-hidden rounded-full bg-slate-100">
        {bands.map((b) => (
          <div
            key={b.level}
            data-testid={`range-${b.level}`}
            className={COLOURS[b.level]}
            style={{ width: `${span > 0 ? (Math.max(b.to - b.from + 1, 0) / span) * 100 : 0}%` }}
          />
        ))}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-700">
        {bands.map((b) => (
          <li key={b.level} className="flex items-center gap-1.5">
            <span className={`inline-block h-2.5 w-2.5 rounded-full ${COLOURS[b.level]}`} aria-hidden="true" />
            <span className="font-semibold">{b.level}</span>
            <span data-testid={`range-text-${b.level}`}>
              {b.from}–{b.to}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
