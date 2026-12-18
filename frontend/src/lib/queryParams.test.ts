import { describe, expect, it } from 'vitest'
import { buildParameters, type ParameterEntry } from './queryParams'
import { describeQueryError } from './query'
import { ApiError } from './api'

const e = (over: Partial<ParameterEntry>, id = 1): ParameterEntry => ({ id, name: '', type: 'text', value: '', ...over })

describe('buildParameters', () => {
  it('sends nothing for mode none', () => {
    expect(buildParameters('none', [e({ value: 'ignored' })])).toEqual({ ok: true, value: undefined })
  })

  it('builds positional values in order with explicit types', () => {
    const r = buildParameters('positional', [
      e({ value: 'B01' }, 1), e({ type: 'number', value: '42' }, 2), e({ type: 'number', value: '-1.5e2' }, 3),
      e({ type: 'boolean', value: 'false' }, 4), e({ type: 'null' }, 5),
    ])
    expect(r).toEqual({ ok: true, value: ['B01', 42, -150, false, null] })
  })

  it('builds named values and keeps text exactly as typed (no trimming, no interpretation)', () => {
    const r = buildParameters('named', [e({ name: ' b ', value: " x'; DROP TABLE t; -- " })])
    expect(r).toEqual({ ok: true, value: { b: " x'; DROP TABLE t; -- " } })
  })

  it('treats a __proto__ parameter name as plain data', () => {
    const r = buildParameters('named', [e({ name: '__proto__', value: 'v' })])
    expect(r.ok).toBe(true)
    if (r.ok) expect(JSON.stringify(r.value)).toBe('{"__proto__":"v"}')
  })

  it.each([
    ['named', [e({ name: '1a', value: 'x' })], /not a valid parameter name/],
    ['named', [e({ name: 'a b', value: 'x' })], /not a valid parameter name/],
    ['named', [e({ name: '', value: 'x' })], /not a valid parameter name/],
    ['named', [e({ name: 'a', value: 'x' }, 1), e({ name: 'a', value: 'y' }, 2)], /used twice/],
    ['positional', [e({ type: 'number', value: 'abc' })], /enter a number/],
    ['positional', [e({ type: 'number', value: '' })], /enter a number/],
    ['positional', [e({ type: 'number', value: '9007199254740993' })], /too large/],
    ['positional', [e({ type: 'number', value: '1e999' })], /not finite/],
    ['positional', [e({ type: 'boolean', value: '' })], /true or false/],
    ['positional', [e({ value: 'x'.repeat(1001) })], /limited to 1000/],
    ['positional', [e({ value: 'a\u0000b' })], /invalid character/],
    ['positional', Array.from({ length: 51 }, (_, i) => e({ value: 'x' }, i)), /At most 50/],
  ] as const)('refuses invalid input (%s)', (mode, entries, message) => {
    const r = buildParameters(mode, [...entries])
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.error).toMatch(message)
  })
})

describe('describeQueryError', () => {
  it('maps statuses to fixed kinds and keeps only the envelope message and ids', () => {
    const err = new ApiError('The query exceeded the time limit.', 504, 'query_timeout')
    err.executionId = '0123456789abcdef'
    err.requestId = 'abc'
    const f = describeQueryError(err)
    expect(f).toMatchObject({ kind: 'timeout', message: 'The query exceeded the time limit.', executionId: '0123456789abcdef' })
    expect(describeQueryError(new ApiError('x', 408)).kind).toBe('timeout')
    expect(describeQueryError(new ApiError('x', 401)).kind).toBe('auth')
    expect(describeQueryError(new ApiError('x', 418)).kind).toBe('server')
  })

  it('never exposes a non-API error text', () => {
    const f = describeQueryError(new TypeError('Failed to fetch http://secret.internal/db?password=1'))
    expect(f.kind).toBe('network')
    expect(JSON.stringify(f)).not.toMatch(/secret|password|Failed to fetch/)
    expect(describeQueryError('string error').kind).toBe('network')
  })

  it('formats 422 field problems without the body prefix', () => {
    const f = describeQueryError(new ApiError('Invalid request.', 422, 'validation_error', [{ loc: ['body', 'sql'], msg: 'bad' }]))
    expect(f.fields).toEqual(['sql: bad'])
  })

  it('shows a clear, fixed message when a query is blocked for high risk, without internal details', () => {
    const err = new ApiError('score 87 over threshold 60 (internal)', 403, 'high_risk_blocked')
    err.executionId = 'exec-1'
    const f = describeQueryError(err)
    expect(f.kind).toBe('risk_blocked')
    expect(f.title).toBe('Queries are temporarily blocked')
    expect(f.message).toMatch(/temporarily blocked/i)
    expect(f.message).toMatch(/was not run/i)
    expect(`${f.title} ${f.message}`).not.toMatch(/87|threshold|score|internal/i)
    expect(f.executionId).toBe('exec-1')
  })

  it.each(['risk_assessment_unavailable', 'risk_assessment_invalid'])('treats %s as a refused query', (code) => {
    const f = describeQueryError(new ApiError('internal detail', 503, code))
    expect(f.kind).toBe('risk_unavailable')
    expect(f.message).toMatch(/was not run/i)
    expect(f.message).not.toMatch(/internal/i)
  })

  it('leaves an ordinary 403 and 503 unchanged', () => {
    expect(describeQueryError(new ApiError('No.', 403, 'sql_policy_denied')).kind).toBe('forbidden')
    expect(describeQueryError(new ApiError('Down.', 503, 'unavailable')).kind).toBe('unavailable')
  })
})
