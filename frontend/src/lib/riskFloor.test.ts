import { describe, expect, it } from 'vitest'
import {
  ALLOW_ACTIVATION_HELP,
  ALLOW_POLICY_HELP,
  floorCanTighten,
  humanizeRiskReason,
} from './riskFloor'

describe('riskFloor helpers', () => {
  it('explains ALLOW relative to configured and adaptive floors', () => {
    expect(ALLOW_POLICY_HELP).toMatch(/raw, unmasked/i)
    expect(ALLOW_POLICY_HELP).toMatch(/configured server risk floor/i)
    expect(ALLOW_POLICY_HELP).toMatch(/adaptive risk/i)
    expect(ALLOW_POLICY_HELP).toMatch(/MASK floor/i)
    expect(ALLOW_POLICY_HELP).toMatch(/MEDIUM/i)
    expect(ALLOW_ACTIVATION_HELP).toMatch(/never bypasses those floors/i)
    expect(ALLOW_ACTIVATION_HELP).toMatch(/MASK floor or MEDIUM risk/i)
  })

  it('humanizes SERVER_FLOOR and adaptive risk reason codes', () => {
    expect(humanizeRiskReason('SERVER_FLOOR')).toBe('Configured server risk floor')
    expect(humanizeRiskReason('RISK_MEDIUM_S40')).toBe('Adaptive risk floor (MEDIUM)')
    expect(humanizeRiskReason('RISK_HIGH_S75')).toBe('Adaptive risk floor (HIGH)')
    expect(humanizeRiskReason('RISK_LOW_S3')).toBe('Adaptive risk floor (LOW)')
    expect(humanizeRiskReason('RISK_UNAVAILABLE')).toBe('Risk assessment unavailable')
    expect(humanizeRiskReason(null)).toBe('-')
    expect(humanizeRiskReason('CUSTOM_OPS_CODE')).toBe('CUSTOM_OPS_CODE')
  })

  it('treats MASK and DENY floors as able to tighten policy decisions', () => {
    expect(floorCanTighten('MASK')).toBe(true)
    expect(floorCanTighten('DENY')).toBe(true)
    expect(floorCanTighten('ALLOW')).toBe(false)
    expect(floorCanTighten(null)).toBe(false)
  })
})
