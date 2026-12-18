import type { RiskFloor } from './audit'

/** Shared presentation for query-response and audit risk-floor metadata (no secrets, scores or PII). */

/**
 * Fixed, sanitised labels for known risk-reason codes. Unknown codes are shown as the raw code only
 * (never free text from the server beyond the short code itself).
 */
export function humanizeRiskReason(code: string | null | undefined): string {
  if (!code) return '-'
  if (code === 'SERVER_FLOOR') return 'Configured server risk floor'
  if (code === 'INCIDENT_LOCKDOWN') return 'Incident lockdown'
  if (code === 'RISK_UNAVAILABLE') return 'Risk assessment unavailable'
  if (code === 'OPERATOR_FLOOR') return 'Operator-configured floor'
  const adaptive = /^RISK_(LOW|MEDIUM|HIGH)_S(\d+)$/.exec(code)
  if (adaptive) {
    const level = adaptive[1]
    if (level === 'LOW') return 'Adaptive risk floor (LOW)'
    if (level === 'MEDIUM') return 'Adaptive risk floor (MEDIUM)'
    return 'Adaptive risk floor (HIGH)'
  }
  return code
}

/** Whether a MASK/DENY floor can tighten a more permissive policy decision (including ALLOW). */
export function floorCanTighten(floor: RiskFloor | null | undefined): boolean {
  return floor === 'MASK' || floor === 'DENY'
}

export const ALLOW_POLICY_HELP =
  'An ALLOW policy permits raw, unmasked values only when the policy evaluator selects it and the configured server risk floor and adaptive risk enforcement also permit raw output. A MASK floor (for example SERVER_FLOOR) or MEDIUM adaptive risk can still force full masking. ALLOW needs one exact role, an explicit connection and a justification, and it only takes effect once activated.'

export const ALLOW_ACTIVATION_HELP =
  'Activating this ALLOW policy permits the selected role to receive unmasked values only when the evaluator selects it and the configured and adaptive risk floors also allow raw output. A MASK floor or MEDIUM risk can still force masking; ALLOW never bypasses those floors.'
