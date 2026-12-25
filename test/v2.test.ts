import type { SEncryptV2Options } from '#src/index.js'
import { Buffer } from 'node:buffer'
import { createCipheriv, createHash, hkdfSync } from 'node:crypto'
import { inspect } from 'node:util'
import { SEncrypt } from '#src/index.js'
import { afterEach, describe, expect, it, vi } from 'vitest'
import rows from './fixtures/published-ciphertexts.json'
// Never regenerate: users hold values made this way.
import vectors from './fixtures/v2-vectors.json'
import { AesGcmEncrypter } from './utils/encrypter/aes-gcm'
import { SimpleEncrypter } from './utils/encrypter/simple'
import { MemoryStorage } from './utils/storage/memory'

const sha256 = (input: string) => createHash('sha256').update(input).digest('hex')
const [k1, k2] = ['1'.repeat(64), '2'.repeat(64)]
const onlyK1 = { current: 'k1', keys: { k1 } }
const both = { current: 'k2', keys: { k1, k2 } }

class AtomicStorage extends MemoryStorage {
  atomic = true

  async setSaltIfAbsent(partition: string, id: string, value: string) {
    return this.saltStore[`${partition}#${id}`] ||= value
  }

  async deleteCiphertextIfEqual(partition: string, id: string, ciphertext: string) {
    if (this.cipherStore[`${partition}#${id}`] !== ciphertext)
      return false
    delete this.cipherStore[`${partition}#${id}`]
    return true
  }

  async replaceCiphertextIfEqual(partition: string, id: string, ciphertext: string, replacement: string) {
    if (this.cipherStore[`${partition}#${id}`] !== ciphertext)
      return false
    this.cipherStore[`${partition}#${id}`] = replacement
    return true
  }
}

function make(storage: MemoryStorage, options?: SEncryptV2Options) {
  return new SEncrypt(storage, sha256, new AesGcmEncrypter(), options)
}

/** Runs `action` once, just before the next call of `method`. */
function before(storage: AtomicStorage, method: 'deleteCiphertextIfEqual' | 'replaceCiphertextIfEqual', action: () => Promise<unknown>) {
  const original = storage[method] as (...args: string[]) => Promise<boolean>
  storage[method] = async (...args: string[]) => {
    storage[method] = original
    await action()
    return await original.apply(storage, args)
  }
}

afterEach(() => { vi.restoreAllMocks() })

describe('v2 format', () => {
  function fields(...values: string[]) {
    return Buffer.concat(values.flatMap((value) => {
      const length = Buffer.alloc(4)
      length.writeUInt32BE(Buffer.byteLength(value))
      return [length, Buffer.from(value)]
    }))
  }

  it.each(vectors)('fixed vector $partition/$id', async ({ keyName, secret, salt, partition, id, iv, plaintext, ciphertext }) => {
    const nonce = Buffer.from(iv, 'hex')

    const key = Buffer.from(hkdfSync('sha256', secret, salt, fields('sencrypt:v2:key', partition, id), 32))
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(fields('sencrypt:v2', keyName, partition, id))
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag()])
    expect(`sencrypt:v2:${keyName}:${nonce.toString('base64')}:${encrypted.toString('base64')}`).toBe(ciphertext)

    const storage = new AtomicStorage()
    await storage.setSalt(partition, id, salt)
    const { encrypt, decrypt } = make(storage, { current: keyName, keys: { [keyName]: secret } })
    await expect(decrypt('', partition, id, ciphertext)).resolves.toBe(plaintext)

    vi.spyOn(crypto, 'getRandomValues').mockImplementation((array: any) => {
      array.set(nonce)
      return array
    })
    await expect(encrypt('', partition, id, plaintext)).resolves.toBe(ciphertext)
  })

  it('round trips values of every length around the base64 and chunk borders', async () => {
    const { encrypt, decrypt } = make(new AtomicStorage(), onlyK1)
    for (const length of [1, 2, 3, 4, 12_271, 12_272, 12_273, 100_000]) {
      const plaintext = 'é'.repeat(length)
      await expect(decrypt('', 'p', 'id', await encrypt('', 'p', 'id', plaintext))).resolves.toBe(plaintext)
    }
  })

  it('works without native base64', async () => {
    const original = Uint8Array.prototype.toBase64
    Object.assign(Uint8Array.prototype, { toBase64: undefined })
    vi.resetModules()
    try {
      const { SEncrypt: Fresh } = await import('#src/index.js')
      const storage = new AtomicStorage()
      const value = await new Fresh(storage, sha256, new AesGcmEncrypter(), onlyK1).encrypt('', 'p', 'id', 'x'.repeat(30_000))
      await expect(make(storage, onlyK1).decrypt('', 'p', 'id', value)).resolves.toBe('x'.repeat(30_000))
    }
    finally {
      if (original)
        Object.assign(Uint8Array.prototype, { toBase64: original })
      vi.resetModules()
    }
  })

  it('rejects a change to any part of the value', async () => {
    const storage = new AtomicStorage()
    const { encrypt, decrypt } = make(storage, { current: 'k1', keys: { k1, k2: k1 } })
    const value = await encrypt('', 'p', 'id', 'pt') // 18 bytes: the last base64 group has no spare bits
    for (let i = 0; i < value.length; i++) {
      const changed = value.slice(0, i) + (value[i] === 'A' ? 'B' : 'A') + value.slice(i + 1)
      await expect(decrypt('', 'p', 'id', changed), changed).rejects.toThrowError()
    }
    // The same secret under another name: only the authenticated name differs.
    await expect(decrypt('', 'p', 'id', value.replace(':k1:', ':k2:'))).rejects.toThrowError('Decrypt failed')

    for (const changed of [value.slice(0, -4), `${value}:`, `${value}AAAA`, `${value}\n`, 'sencrypt:v2:', 'sencrypt:v2:k1', 'sencrypt:v2:k1::'])
      await expect(decrypt('', 'p', 'id', changed), changed).rejects.toThrowError()
    await expect(decrypt('', 'p', 'id', value.replace('v2:k1:', 'v2:k1:AAAA'))).rejects.toThrowError('Invalid v2 ciphertext')
    await expect(decrypt('', 'p', 'id', value)).resolves.toBe('pt')
  })

  it('accepts only one spelling of the base64', async () => {
    const { encrypt, decrypt } = make(new AtomicStorage(), onlyK1)
    const value = await encrypt('', 'p', 'id', 'x') // 17 bytes: ends in "=", with 2 spare bits
    expect(value.at(-1)).toBe('=')
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    const spare = `${value.slice(0, -2) + alphabet[alphabet.indexOf(value.at(-2)!) + 1]}=`
    for (const changed of [spare, value.slice(0, -1), `${value.slice(0, -5)} ${value.slice(-5)}`])
      await expect(decrypt('', 'p', 'id', changed), changed).rejects.toThrowError('Invalid v2 ciphertext')
  })

  it('does not open in another record, even with its salt moved along', async () => {
    const storage = new AtomicStorage()
    const { encryptStore, decrypt } = make(storage, onlyK1)
    const value = await encryptStore('', 'ab', 'c', 'pt')
    const salt = await storage.getSalt('ab', 'c')
    for (const [partition, id] of [['ab', 'd'], ['a', 'bc'], ['abc', 'c'], ['c', 'ab']]) {
      await storage.setSalt(partition, id, salt)
      await expect(decrypt('', partition, id, value)).rejects.toThrowError('Decrypt failed')
    }
    await storage.setSalt('ab', 'c', 'other')
    await expect(decrypt('', 'ab', 'c', value)).rejects.toThrowError('Decrypt failed')
  })

  it('rejects malformed Unicode and non-string records before creating a salt', async () => {
    const storage = new AtomicStorage()
    const { encrypt, decrypt } = make(storage, onlyK1)
    await expect(encrypt('', '\uD800', 'id', 'pt')).rejects.toThrowError('well-formed')
    await expect(encrypt('', 'p', 'a\uDC00', 'pt')).rejects.toThrowError('well-formed')
    await expect(encrypt('', 'p', 'id', 'secret\uD800')).rejects.toThrowError(/^Plaintext must be well-formed Unicode$/)
    await expect(encrypt('', 'p', 1 as any, 'pt')).rejects.toThrowError('Params invalid')
    await expect(encrypt('', 'p', 'id', '')).rejects.toThrowError('Params invalid')
    await expect(decrypt('', 'p', '\uD800', 'sencrypt:v2:k1:A:A')).rejects.toThrowError('well-formed')
    expect(storage.saltStore).toEqual({})
  })

  it('reports a missing salt and does not create one', async () => {
    const storage = new AtomicStorage()
    const { encryptStore, decryptStored, rotate } = make(storage, onlyK1)
    await encryptStore('', 'p', 'id', 'pt')
    storage.saltStore = {}
    await expect(decryptStored('', 'p', 'id')).rejects.toThrowError('Salt not found for partition p and id id')
    await expect(make(storage, both).rotate('', 'p', 'id')).rejects.toThrowError('Salt not found')
    await expect(rotate('', 'p', 'id')).resolves.toBe(false)
    expect(storage.saltStore).toEqual({})
  })

  it('uses one salt when two processes encrypt for a new id at the same time', async () => {
    const storage = new AtomicStorage()
    const values = await Promise.all(['a', 'b'].map(plaintext => make(storage, onlyK1).encrypt('', 'p', 'id', plaintext)))
    await expect(Promise.all(values.map(value => make(storage, onlyK1).decrypt('', 'p', 'id', value)))).resolves.toEqual(['a', 'b'])

    storage.saltStore = {}
    storage.setSaltIfAbsent = async () => undefined as any
    await expect(make(storage, onlyK1).encrypt('', 'p', 'id', 'pt')).rejects.toThrowError('setSaltIfAbsent must return')
  })
})

describe('v2 options', () => {
  it('refuses unsafe ones without quoting them', () => {
    const secret = 'do-not-print-me'
    const invalid: any[] = [
      {},
      { current: 'k1' },
      { current: 'k2', keys: { k1 } },
      { current: 'toString', keys: { k1 } },
      { current: 'k1', keys: { k1: undefined } },
      { current: 'k1', keys: { k1: secret } },
      { current: 'k1', keys: { k1: `${secret}${'x'.repeat(40)}\uD800` } },
      { current: 'k1', keys: { k1, old: secret } },
      { current: 'k1', keys: { k1, [`${secret}:`]: k2 } },
      { current: 'k1', keys: { k1, ['x'.repeat(65)]: k2 } },
      { current: secret, keys: { k1 } },
      { ...onlyK1, write: secret },
      { ...onlyK1, readV1: 'false' },
      { ...onlyK1, write: 'v1', readV1: false },
    ]
    for (const options of invalid) {
      let message = ''
      try {
        make(new AtomicStorage(), options)
      }
      catch (error) {
        message = (error as Error).message
      }
      expect(message, JSON.stringify(options)).toMatch(/must|cannot/)
      expect(message).not.toContain(secret)
    }
  })

  it('needs an atomic storage', () => {
    expect(() => make(new MemoryStorage(), onlyK1)).toThrowError('`atomic` storage')
    for (const missing of [{ atomic: false }, { setSaltIfAbsent: undefined }, { deleteCiphertextIfEqual: undefined }])
      expect(() => make(Object.assign(new AtomicStorage(), missing) as any, onlyK1)).toThrowError('`atomic` storage')
  })

  it('reports a key name it does not know', async () => {
    const storage = new AtomicStorage()
    await make(storage, both).encryptStore('', 'p', 'id', 'pt')
    await expect(make(storage, onlyK1).decryptStored('', 'p', 'id')).rejects.toThrowError('Unknown key name "k2"')
    const value = await storage.getCiphertext('p', 'id')
    for (const name of ['__proto__', 'constructor'])
      await expect(make(storage, both).decrypt('', 'p', 'id', value.replace('k2', name))).rejects.toThrowError(`Unknown key name "${name}"`)
  })

  it('accepts key names that objects already have', async () => {
    const { encrypt, decrypt } = make(new AtomicStorage(), { current: '__proto__', keys: { ['__proto__']: k1, constructor: k2 } as any })
    const value = await encrypt('', 'p', 'id', 'pt')
    expect(value).toContain('sencrypt:v2:__proto__:')
    await expect(decrypt('', 'p', 'id', value)).resolves.toBe('pt')
  })

  it('does not show secrets when an instance is logged', () => {
    expect(inspect(make(new AtomicStorage(), onlyK1), { depth: 9, showHidden: true })).not.toContain(k1)
  })
})

describe('v1 values', () => {
  it.each(rows)('sencrypt $sencrypt with shash $shash: $partition/$id is readable and can be rotated', async ({ appSalt, partition, id, plaintext, storedSalt, ciphertext }) => {
    const storage = new AtomicStorage()
    await storage.setSalt(partition, id, storedSalt)
    await storage.setCiphertext(partition, id, ciphertext)
    const { decryptStored, decryptStoredFlash, rotate } = make(storage, onlyK1)

    await expect(decryptStored(appSalt as string, partition, id)).resolves.toBe(plaintext)
    await expect(rotate(appSalt as string, partition, id)).resolves.toBe(true)
    await expect(storage.getCiphertext(partition, id)).resolves.toMatch(/^sencrypt:v2:k1:/)
    await expect(storage.getSalt(partition, id)).resolves.toBe(storedSalt)
    await expect(decryptStoredFlash('', partition, id)).resolves.toBe(plaintext)
  })

  it('are still written with `write: \'v1\'`, which already reads v2', async () => {
    const storage = new AtomicStorage()
    const stage1 = make(storage, { ...onlyK1, write: 'v1' })
    await expect(stage1.encryptStore('app', 'p', 'id', 'pt')).resolves.not.toContain('sencrypt:v2')
    await expect(make(storage).decryptStored('app', 'p', 'id')).resolves.toBe('pt')
    await expect(stage1.rotate('app', 'p', 'id')).rejects.toThrowError('write: \'v2\'')

    await make(storage, onlyK1).encryptStore('app', 'p', 'id', 'new')
    await expect(stage1.decryptStored('app', 'p', 'id')).resolves.toBe('new')
  })

  it('are refused with `readV1: false`', async () => {
    const storage = new AtomicStorage()
    await make(storage).encryptStore('app', 'p', 'id', 'pt')
    const strict = make(storage, { ...onlyK1, readV1: false })
    for (const call of [strict.decryptStored, strict.decryptStoredFlash, strict.rotate])
      await expect(call('app', 'p', 'id')).rejects.toThrowError('`readV1` is false')
    await expect(make(storage).decryptStored('app', 'p', 'id')).resolves.toBe('pt')

    await strict.encryptStore('app', 'p', 'id', 'new')
    await expect(strict.decryptStored('app', 'p', 'id')).resolves.toBe('new')
  })

  it('are not written when the encrypter makes one that looks like v2', async () => {
    const storage = new AtomicStorage()
    const plaintext = 'sencrypt:v2:k1:'
    const { encryptStore } = new SEncrypt(storage, sha256, new SimpleEncrypter(), { ...onlyK1, write: 'v1' })
    await expect(encryptStore('app', 'p', 'id', plaintext)).rejects.toThrowError('read as v2')
    expect(storage.cipherStore).toEqual({})

    // Without the options, nothing changes.
    const plain = new SEncrypt(storage, sha256, new SimpleEncrypter())
    await plain.encryptStore('app', 'p', 'id', plaintext)
    await expect(plain.decryptStored('app', 'p', 'id')).resolves.toBe(plaintext)
  })
})

describe('rotate', () => {
  it('moves a value to the current key, after which the old key is not needed', async () => {
    const storage = new AtomicStorage()
    await make(storage, onlyK1).encryptStore('', 'p', 'id', 'pt')
    const { decryptStored, rotate } = make(storage, both)
    await expect(decryptStored('', 'p', 'id')).resolves.toBe('pt')

    await expect(rotate('', 'p', 'id')).resolves.toBe(true)
    await expect(rotate('', 'p', 'id')).resolves.toBe(false)
    await expect(rotate('', 'p', 'missing')).resolves.toBe(false)
    await expect(make(storage, { current: 'k2', keys: { k2 } }).decryptStored('', 'p', 'id')).resolves.toBe('pt')
  })

  it('needs the options and the storage method', async () => {
    const storage = new AtomicStorage()
    await make(storage, onlyK1).encryptStore('', 'p', 'id', 'pt')
    await expect(make(storage).rotate('', 'p', 'id')).rejects.toThrowError('rotate needs the v2 options')

    storage.replaceCiphertextIfEqual = undefined as any
    const { rotate, decryptStoredFlash } = make(storage, both)
    await expect(rotate('', 'p', 'id')).rejects.toThrowError('`replaceCiphertextIfEqual`')
    await expect(decryptStoredFlash('', 'p', 'id')).resolves.toBe('pt')
  })

  it('stops when the storage misreports the replacement', async () => {
    const storage = new AtomicStorage()
    await make(storage, onlyK1).encryptStore('', 'p', 'id', 'pt')
    storage.replaceCiphertextIfEqual = async () => false
    await expect(make(storage, both).rotate('', 'p', 'id')).rejects.toThrowError('did not change')
    storage.replaceCiphertextIfEqual = async () => undefined as any
    await expect(make(storage, both).rotate('', 'p', 'id')).rejects.toThrowError('must return a boolean')
  })

  it('keeps a value stored meanwhile, and rotates it if it needs to', async () => {
    const storage = new AtomicStorage()
    const old = make(storage, onlyK1)
    const { decryptStored, encryptStore, rotate } = make(storage, both)
    await old.encryptStore('', 'p', 'id', 'first')

    before(storage, 'replaceCiphertextIfEqual', () => old.encryptStore('', 'p', 'id', 'second'))
    await expect(rotate('', 'p', 'id')).resolves.toBe(true)
    await expect(storage.getCiphertext('p', 'id')).resolves.toContain(':k2:')
    await expect(decryptStored('', 'p', 'id')).resolves.toBe('second')

    await old.encryptStore('', 'p', 'id', 'third')
    before(storage, 'replaceCiphertextIfEqual', () => encryptStore('', 'p', 'id', 'fourth'))
    await expect(rotate('', 'p', 'id')).resolves.toBe(false)
    await expect(decryptStored('', 'p', 'id')).resolves.toBe('fourth')
  })

  it('does not bring back a one-time secret read meanwhile', async () => {
    const storage = new AtomicStorage()
    await make(storage, onlyK1).encryptStore('', 'p', 'id', 'once')
    const { decryptStoredFlash, rotate } = make(storage, both)
    before(storage, 'replaceCiphertextIfEqual', async () => {
      await expect(decryptStoredFlash('', 'p', 'id')).resolves.toBe('once')
    })
    await expect(rotate('', 'p', 'id')).resolves.toBe(false)
    expect(storage.cipherStore).toEqual({})
  })
})

describe('decryptStoredFlash', () => {
  it('still returns a secret that was rotated meanwhile, and only once', async () => {
    const storage = new AtomicStorage()
    await make(storage).encryptStore('app', 'p', 'id', 'once')
    const { decryptStoredFlash, rotate } = make(storage, both)
    const { deleteCiphertextIfEqual } = storage
    const rotated = Promise.withResolvers<void>()
    let calls = 0
    storage.deleteCiphertextIfEqual = async (...args) => {
      // Every caller has read the v1 value by now.
      if (++calls === 3)
        await rotate('app', 'p', 'id').then(() => rotated.resolve())
      await rotated.promise
      return await deleteCiphertextIfEqual.apply(storage, args)
    }
    const results = await Promise.allSettled([1, 2, 3].map(() => decryptStoredFlash('app', 'p', 'id')))
    expect(results.filter(r => r.status === 'fulfilled').map(r => r.value)).toEqual(['once'])
    expect(storage.cipherStore).toEqual({})
  })

  it('keeps a different secret stored meanwhile', async () => {
    const storage = new AtomicStorage()
    const { decryptStored, decryptStoredFlash, encryptStore } = make(storage, onlyK1)
    await encryptStore('', 'p', 'id', 'old')
    before(storage, 'deleteCiphertextIfEqual', () => encryptStore('', 'p', 'id', 'new'))
    await expect(decryptStoredFlash('', 'p', 'id')).rejects.toThrowError('already read or replaced')
    await expect(decryptStored('', 'p', 'id')).resolves.toBe('new')
  })

  it('stays consistent when everything runs at once', async () => {
    const delay = () => new Promise(resolve => setTimeout(resolve, Math.random() * 3))
    for (let round = 0; round < 30; round++) {
      const storage = new AtomicStorage()
      await make(storage, onlyK1).encryptStore('', 'p', 'id', 'a')
      const { decryptStoredFlash, encryptStore, rotate } = make(storage, both)
      const flash = async () => {
        await delay()
        return await decryptStoredFlash('', 'p', 'id').catch((error) => {
          expect(error.message).toContain('Ciphertext not found')
        })
      }
      const run = async (action: () => Promise<unknown>) => {
        await delay()
        await action()
      }
      const [first, second, third] = await Promise.all([flash(), flash(), flash(), run(() => rotate('', 'p', 'id')), run(() => encryptStore('', 'p', 'id', 'b')), run(() => rotate('', 'p', 'id'))])

      const returned = [first, second, third, await flash()].filter(value => value !== undefined)
      expect(new Set(returned).size).toBe(returned.length)
      expect(returned).toContain('b')
      expect(storage.cipherStore).toEqual({})
    }
  })
})
