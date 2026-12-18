import { MAX_PARAMETERS, MAX_PARAMETER_TEXT_CHARS, type ParameterScalar, type QueryParameters } from './query'

// Parameter values are typed explicitly by the user and sent as a SEPARATE JSON property. They are never spliced
// into the SQL text, and nothing here is stored. The backend validates everything again.

export type ParameterMode = 'none' | 'named' | 'positional'
export type ParameterType = 'text' | 'number' | 'boolean' | 'null'

export interface ParameterEntry {
  id: number
  name: string
  type: ParameterType
  value: string
}

const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/
const INTEGER = /^-?\d+$/
const DECIMAL = /^-?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/

export type ParametersResult = { ok: true; value: QueryParameters | undefined } | { ok: false; error: string }

function scalarOf(entry: ParameterEntry, label: string): { ok: true; value: ParameterScalar } | { ok: false; error: string } {
  switch (entry.type) {
    case 'null':
      return { ok: true, value: null }
    case 'boolean':
      if (entry.value === 'true') return { ok: true, value: true }
      if (entry.value === 'false') return { ok: true, value: false }
      return { ok: false, error: `${label}: choose true or false.` }
    case 'number': {
      const text = entry.value.trim()
      if (INTEGER.test(text)) {
        const n = Number(text)
        if (!Number.isSafeInteger(n)) return { ok: false, error: `${label}: the whole number is too large.` }
        return { ok: true, value: n }
      }
      if (DECIMAL.test(text)) {
        const n = Number(text)
        if (!Number.isFinite(n)) return { ok: false, error: `${label}: the number is not finite.` }
        return { ok: true, value: n }
      }
      return { ok: false, error: `${label}: enter a number.` }
    }
    default:
      if (entry.value.length > MAX_PARAMETER_TEXT_CHARS)
        return { ok: false, error: `${label}: text is limited to ${MAX_PARAMETER_TEXT_CHARS} characters.` }
      if (entry.value.includes('\u0000')) return { ok: false, error: `${label}: contains an invalid character.` }
      return { ok: true, value: entry.value }
  }
}

export function buildParameters(mode: ParameterMode, entries: ParameterEntry[]): ParametersResult {
  if (mode === 'none') return { ok: true, value: undefined }
  if (entries.length > MAX_PARAMETERS) return { ok: false, error: `At most ${MAX_PARAMETERS} parameters are allowed.` }
  if (mode === 'positional') {
    const out: ParameterScalar[] = []
    for (const [i, entry] of entries.entries()) {
      const r = scalarOf(entry, `Parameter ${i + 1}`)
      if (!r.ok) return r
      out.push(r.value)
    }
    return { ok: true, value: out }
  }
  const out: Record<string, ParameterScalar> = Object.create(null) as Record<string, ParameterScalar> // no prototype: "__proto__" is plain data
  for (const entry of entries) {
    const name = entry.name.trim()
    if (!NAME.test(name)) return { ok: false, error: `"${name}" is not a valid parameter name (letters, digits, _).` }
    if (Object.hasOwn(out, name)) return { ok: false, error: `The parameter name "${name}" is used twice.` }
    const r = scalarOf(entry, `Parameter "${name}"`)
    if (!r.ok) return r
    out[name] = r.value
  }
  return { ok: true, value: out }
}
