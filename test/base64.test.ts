import { Buffer } from 'node:buffer'
import { afterEach, describe, expect, it, vi } from 'vitest'

const native = { toBase64: Uint8Array.prototype.toBase64, fromBase64: Uint8Array.fromBase64 }

/** Loads the module as a runtime without the given features would. */
async function load(...missing: ('native' | 'Buffer')[]) {
  vi.resetModules()
  if (missing.includes('native')) {
    Object.assign(Uint8Array.prototype, { toBase64: undefined })
    Object.assign(Uint8Array, { fromBase64: undefined })
  }
  if (missing.includes('Buffer'))
    vi.stubGlobal('Buffer', undefined)
  return await import('#src/base64.js')
}

afterEach(() => {
  vi.unstubAllGlobals()
  if (native.toBase64)
    Object.assign(Uint8Array.prototype, { toBase64: native.toBase64 })
  if (native.fromBase64)
    Object.assign(Uint8Array, { fromBase64: native.fromBase64 })
})

describe.each([
  ['as the runtime is', []],
  ['without native base64', ['native']],
  ['without native base64 and Buffer', ['native', 'Buffer']],
] as const)('%s', (_, missing) => {
  it('round trips standard padded base64', async () => {
    const { toBase64, fromBase64 } = await load(...missing)
    const pool = crypto.getRandomValues(new Uint8Array(40_000))
    for (const [start, end] of [[0, 1], [1, 3], [2, 5], [0, 12_287], [0, 12_288], [5, 12_294], [0, 40_000]]) {
      const base64 = Buffer.from(pool.slice(start, end)).toString('base64')
      expect(toBase64(pool.subarray(start, end))).toBe(base64)
      expect(Buffer.from(fromBase64(base64)!).equals(pool.slice(start, end))).toBe(true)
    }
  })

  it('accepts only the one spelling that is written', async () => {
    const { fromBase64 } = await load(...missing)
    const inputs = ['', 'A', '=', 'AA', 'AA==', 'AB==', 'AAA', 'AAA=', 'AAB=', 'AA= =', 'AA==\n', ' AAAA', 'AA AA', 'AA A', 'AAAA AA==', 'AAAA    ', 'AA==AA==', '--__', '++//', 'AAé=']
    const alphabet = 'AZaz09+/-_== \n!'
    for (let i = 0; i < 5000; i++)
      inputs.push(Array.from(crypto.getRandomValues(new Uint8Array(i % 13)), byte => alphabet[byte % alphabet.length]).join(''))

    for (const input of inputs) {
      const bytes = Buffer.from(input, 'base64')
      const expected = input !== '' && bytes.toString('base64') === input ? bytes.toString('hex') : undefined
      const result = fromBase64(input)
      expect(result && Buffer.from(result).toString('hex'), JSON.stringify(input)).toBe(expected)
    }
  })
})
