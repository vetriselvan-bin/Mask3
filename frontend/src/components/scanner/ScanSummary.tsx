import { Columns3, ScanSearch, ShieldAlert, Table2 } from 'lucide-react'
import type { ReactNode } from 'react'
import { ScanStatusBadge } from './Badges'
import { formatTimestamp, type ScanRun } from '../../lib/scans'

function Card({ icon, label, value, testId }: { icon: ReactNode; label: string; value: number; testId: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex items-center gap-2 text-sm text-slate-500">
        {icon}
        {label}
      </div>
      <p data-testid={testId} className="mt-2 text-3xl font-bold text-slate-900">
        {value.toLocaleString()}
      </p>
    </div>
  )
}

/** Aggregate counts of one scan. There is nothing here that could contain a data value. */
export default function ScanSummary({ scan }: { scan: ScanRun }) {
  return (
    <section aria-label="Scan summary" data-testid="scan-summary" className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-600">
        <ScanStatusBadge value={scan.status} />
        <span>
          {scan.connection_name} · schema <strong className="font-medium text-slate-800">{scan.schema_name}</strong> ·{' '}
          {scan.sample_size} rows sampled per table
        </span>
        <span className="text-slate-400">{formatTimestamp(scan.started_at)}</span>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card icon={<Table2 className="h-4 w-4" aria-hidden="true" />} label="Tables scanned" value={scan.tables_scanned} testId="card-tables" />
        <Card icon={<Columns3 className="h-4 w-4" aria-hidden="true" />} label="Columns scanned" value={scan.columns_scanned} testId="card-columns" />
        <Card
          icon={<ScanSearch className="h-4 w-4" aria-hidden="true" />}
          label="Sensitive columns detected"
          value={scan.sensitive_columns_found}
          testId="card-sensitive"
        />
        <Card
          icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
          label="High-confidence detections"
          value={scan.high_confidence_count}
          testId="card-high"
        />
      </div>
      <p className="text-xs text-slate-500" data-testid="scan-breakdown">
        Medium confidence: {scan.medium_confidence_count} · Low confidence: {scan.low_confidence_count} · Needs review:{' '}
        {scan.review_required_count}
      </p>
    </section>
  )
}
