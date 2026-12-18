import { describe, expect, it } from 'vitest'
import { buildChanges, buildCreateBody, emptyForm, formFromPolicy, hasChanges, validateForm, type PolicyFormState } from './policyForm'
import { policy } from '../test/fakePolicyApi'

const valid = (over: Partial<PolicyFormState> = {}): PolicyFormState => ({
  ...emptyForm(), name: 'Mask e-mail for analysts', decision: 'MASK', role: 'Analyst', strategy: 'EMAIL_MASK', detected_type: 'EMAIL', ...over,
})
const create = (s: PolicyFormState) => validateForm(s, { mode: 'create' })

describe('validateForm', () => {
  it('starts with nothing preselected and requires the basics', () => {
    const e = create(emptyForm())
    expect(emptyForm().decision).toBe('')
    expect(e.name).toBeDefined()
    expect(e.decision).toBeDefined()
    expect(e.role).toBeDefined()
    expect(create(valid())).toEqual({})
  })

  it('validates the priority range and whole numbers', () => {
    for (const bad of ['', '-1', '1001', '1.5', 'abc', '1e3']) expect(create(valid({ priority: bad })).priority).toBeDefined()
    for (const ok of ['0', '100', '1000']) expect(create(valid({ priority: ok })).priority).toBeUndefined()
  })

  it('enforces the scope hierarchy', () => {
    expect(create(valid({ schema_name: 'main' })).schema_name).toBeDefined()
    expect(create(valid({ connection_name: 'c', table_name: 't' })).table_name).toBeDefined()
    expect(create(valid({ connection_name: 'c', schema_name: 's', column_name: 'x' })).column_name).toBeDefined()
    expect(create(valid({ connection_name: 'c', schema_name: 's', table_name: 't', column_name: 'x' }))).toEqual({})
  })

  it('MASK needs a registered, applicable strategy with in-range parameters', () => {
    expect(create(valid({ strategy: '' })).strategy).toBeDefined()
    expect(create(valid({ strategy: 'CUSTOM_MASK' })).strategy).toMatch(/No custom masks are registered/)
    expect(create(valid({ strategy: 'EMAIL_MASK', detected_type: 'PAN' })).strategy).toBeDefined()
    expect(create(valid({ strategy: 'PARTIAL_MASK', detected_type: 'FREE_TEXT' })).strategy).toBeDefined()
    expect(create(valid({ strategy: 'EMAIL_MASK', params: { keep_first: '4' } }))['param:keep_first']).toBeDefined()
    expect(create(valid({ strategy: 'HASH_MASK', detected_type: '', params: { hex_length: '7' } }))['param:hex_length']).toBeDefined()
    expect(create(valid({ strategy: 'HASH_MASK', detected_type: '', params: { hex_length: '65' } }))['param:hex_length']).toBeDefined()
    expect(create(valid({ strategy: 'FULL_MASK', params: { fixed_length: '0' } }))['param:fixed_length']).toBeDefined()
    expect(create(valid({ strategy: 'FULL_MASK', params: { fixed_length: 'x' } }))['param:fixed_length']).toBeDefined()
    expect(create(valid({ strategy: 'FULL_MASK', params: { mask_char: 'Z' } }))['param:mask_char']).toBeDefined()
    expect(create(valid({ strategy: 'PARTIAL_MASK', detected_type: '', params: { keep_first: '8', keep_last: '8' } }))['param:keep_last']).toMatch(/12/)
    expect(create(valid({ strategy: 'PARTIAL_MASK', detected_type: '', params: { keep_first: '2', keep_last: '4', mask_char: '#' } }))).toEqual({})
  })

  it('does not require a strategy for DENY', () => {
    expect(create(valid({ decision: 'DENY', strategy: '' }))).toEqual({})
  })

  it('ALLOW needs an exact role, a connection and a justification of at least 10 characters', () => {
    const allow = valid({ decision: 'ALLOW', strategy: '', role: 'Admin' })
    const e = create(allow)
    expect(e.connection_name).toBeDefined()
    expect(e.justification).toBeDefined()
    expect(create({ ...allow, role: '*', connection_name: 'c', justification: 'Approved by the DPO' }).role).toBeDefined()
    expect(create({ ...allow, connection_name: 'c', justification: 'too short' }).justification).toBeDefined()
    expect(create({ ...allow, connection_name: 'c', justification: 'Approved by the DPO' })).toEqual({})
  })

  it('requires a 5-300 character change reason when editing (optional when creating)', () => {
    const edit = (reason: string) => validateForm(valid({ change_reason: reason }), { mode: 'edit' })
    expect(edit('').change_reason).toBeDefined()
    expect(edit('abcd').change_reason).toBeDefined()
    expect(edit('x'.repeat(301)).change_reason).toBeDefined()
    expect(edit('Tune it').change_reason).toBeUndefined()
    expect(create(valid({ change_reason: 'abc' })).change_reason).toBeDefined()
    expect(create(valid({ change_reason: '' })).change_reason).toBeUndefined()
  })

  it('refuses to edit active ALLOW policies or to turn an active policy into ALLOW', () => {
    const s = valid({ change_reason: 'Reasonable reason' })
    expect(validateForm(s, { mode: 'edit', wasActive: true, wasAllow: true }).decision).toBeDefined()
    expect(validateForm({ ...s, decision: 'ALLOW', connection_name: 'c', role: 'Admin', justification: 'Approved by the DPO' }, { mode: 'edit', wasActive: true }).decision).toBeDefined()
    expect(validateForm(s, { mode: 'edit', wasActive: true })).toEqual({})
  })
})

describe('buildCreateBody', () => {
  it('sends only the definition fields - never an id, version, active flag or actor', () => {
    const body = buildCreateBody(valid({ description: ' d ', connection_name: 'c', priority: '250', params: { keep_first: '2', mask_domain: 'true', mask_char: '#' }, change_reason: 'Initial rollout' }))
    expect(body).toEqual({
      name: 'Mask e-mail for analysts', description: 'd', connection_name: 'c', detected_type: 'EMAIL', role: 'Analyst',
      decision: 'MASK', strategy: 'EMAIL_MASK', strategy_params: { keep_first: 2, mask_domain: true, mask_char: '#' }, priority: 250,
      change_reason: 'Initial rollout',
    })
    for (const forbidden of ['id', 'version', 'is_active', 'created_by', 'updated_by', 'actor', 'expected_version', 'created_at']) {
      expect(body).not.toHaveProperty(forbidden)
    }
  })

  it('omits empty optional fields and the strategy for DENY', () => {
    const body = buildCreateBody(valid({ decision: 'DENY', strategy: 'EMAIL_MASK', params: { keep_first: '1' } }))
    expect(body).toEqual({ name: 'Mask e-mail for analysts', detected_type: 'EMAIL', role: 'Analyst', decision: 'DENY', priority: 100 })
  })
})

describe('buildChanges', () => {
  const stored = policy(7, { description: 'old', strategy_params: { keep_first: 1, mask_char: '*', mask_domain: false } })

  it('is empty when nothing changed (stored defaults round-trip through the form)', () => {
    expect(hasChanges(buildChanges(stored, formFromPolicy(stored)))).toBe(false)
  })

  it('contains only changed fields; an emptied nullable field becomes an explicit null', () => {
    const form = { ...formFromPolicy(stored), priority: '300', description: '' }
    expect(buildChanges(stored, form)).toEqual({ priority: 300, description: null })
  })

  it('sends strategy and parameters together when the strategy parameters change', () => {
    const form = { ...formFromPolicy(stored), params: { ...formFromPolicy(stored).params, keep_first: '2' } }
    expect(buildChanges(stored, form)).toEqual({ strategy_params: { keep_first: 2, mask_char: '*', mask_domain: false } })
  })

  it('clears the strategy when the decision changes away from MASK', () => {
    const form = { ...formFromPolicy(stored), decision: 'DENY' as const }
    expect(buildChanges(stored, form)).toEqual({ decision: 'DENY', strategy: null, strategy_params: null })
  })

  it('keeps stored parameters the form has no input for (e.g. the HASH key label)', () => {
    const hash = policy(8, { strategy: 'HASH_MASK', detected_type: null, strategy_params: { hex_length: 16, key_label: 'default' } })
    expect(hasChanges(buildChanges(hash, formFromPolicy(hash)))).toBe(false)
    expect(buildChanges(hash, { ...formFromPolicy(hash), params: { hex_length: '24', key_label: 'default' } })).toEqual({
      strategy_params: { hex_length: 24, key_label: 'default' },
    })
  })
})
