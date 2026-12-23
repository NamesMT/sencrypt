import type { SEncryptStorageInterface } from '#src/index.js'
import { SEncrypt } from '#src/index.js'
import { describe, expect, it } from 'vitest'
import { AesGcmEncrypter } from './utils/encrypter/aes-gcm'
import { MemoryStorage } from './utils/storage/memory'

const hasher = (input: string) => `hashed:${input}`

function setup<T extends SEncryptStorageInterface>(storage: T) {
  const { encryptStore, decrypt, decryptStored, decryptStoredFlash } = new SEncrypt(storage, hasher, new AesGcmEncrypter())
  return { storage, encryptStore, decrypt, decryptStored, decryptStoredFlash }
}

/** Runs `action` once, right after the next decryption finishes. */
function afterNextDecrypt(storage: SEncryptStorageInterface, action: () => Promise<unknown>) {
  const encrypter = new AesGcmEncrypter()
  let done = false
  return new SEncrypt(storage, hasher, {
    encrypt: encrypter.encrypt,
    decrypt: async (ciphertext, password) => {
      const plaintext = await encrypter.decrypt(ciphertext, password)
      if (!done) {
        done = true
        await action()
      }
      return plaintext
    },
  })
}

class AtomicStorage extends MemoryStorage {
  atomic = true

  async setSaltIfAbsent(partition: string, id: string, value: string) {
    return this.saltStore[`${partition}#${id}`] ||= value
  }

  async deleteCiphertextIfEqual(partition: string, id: string, ciphertext: string) {
    const key = `${partition}#${id}`
    if (this.cipherStore[key] !== ciphertext)
      return false
    delete this.cipherStore[key]
    return true
  }
}

describe('decrypt', () => {
  it('reports a missing salt and does not create one', async () => {
    const { storage, encryptStore, decrypt, decryptStored, decryptStoredFlash } = setup(new MemoryStorage())
    const ciphertext = await encryptStore('app', 'p', 'id', 'pt')
    storage.saltStore = {}

    const missing = 'Salt not found for partition p and id id'
    await expect(decrypt('app', 'p', 'id', ciphertext)).rejects.toThrowError(missing)
    await expect(decryptStored('app', 'p', 'id')).rejects.toThrowError(missing)
    await expect(decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError(missing)
    expect(storage.saltStore).toEqual({})
    await expect(storage.getCiphertext('p', 'id')).resolves.toBe(ciphertext)
  })

  it('keeps the data readable after a salt read wrongly comes back empty', async () => {
    const { storage, encryptStore, decryptStored } = setup(new MemoryStorage())
    await encryptStore('app', 'p', 'id', 'pt')

    const { getSalt } = storage
    storage.getSalt = async () => {
      storage.getSalt = getSalt
      return undefined
    }
    await expect(decryptStored('app', 'p', 'id')).rejects.toThrowError('Salt not found')
    await expect(decryptStored('app', 'p', 'id')).resolves.toBe('pt')
  })
})

describe.each([['basic storage', MemoryStorage], ['atomic storage', AtomicStorage]])('decryptStoredFlash with %s', (_, Storage) => {
  it('returns the secret to only one of several concurrent callers', async () => {
    const storage = new Storage()
    const a = setup(storage)
    const b = setup(storage)
    await a.encryptStore('app', 'p', 'id', 'once')

    // Slow writes, so every caller still sees the secret when it checks before clearing.
    const setCiphertext = storage.setCiphertext.bind(storage)
    storage.setCiphertext = async (...args) => {
      await new Promise(resolve => setTimeout(resolve, 20))
      await setCiphertext(...args)
    }

    const results = await Promise.allSettled([a, b, a, b].map(({ decryptStoredFlash }) => decryptStoredFlash('app', 'p', 'id')))
    expect(results.filter(r => r.status === 'fulfilled').map(r => r.value)).toEqual(['once'])
    for (const r of results.filter(r => r.status === 'rejected'))
      expect(r.reason.message).toContain('Ciphertext not found for partition p and id id')
  })

  it('does not return a secret that was consumed while it was decrypting', async () => {
    const { storage, encryptStore, decryptStoredFlash } = setup(new Storage())
    await encryptStore('app', 'p', 'id', 'once')

    const late = afterNextDecrypt(storage, () => decryptStoredFlash('app', 'p', 'id'))
    await expect(late.decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('Ciphertext not found')
  })

  it('can be read again when clearing it failed', async () => {
    const { storage, encryptStore, decryptStoredFlash } = setup(new Storage())
    await encryptStore('app', 'p', 'id', 'once')

    const method = 'atomic' in storage ? 'deleteCiphertextIfEqual' : 'setCiphertext'
    const original = (storage as any)[method]
    ;(storage as any)[method] = async () => {
      (storage as any)[method] = original
      throw new Error('database down')
    }
    await expect(decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('database down')
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
  })
})

describe('decryptStoredFlash replaced while decrypting', () => {
  it('basic storage: returns the old value and keeps the newer one', async () => {
    const { storage, encryptStore, decryptStored } = setup(new MemoryStorage())
    await encryptStore('app', 'p', 'id', 'old')

    const flash = afterNextDecrypt(storage, () => encryptStore('app', 'p', 'id', 'new'))
    await expect(flash.decryptStoredFlash('app', 'p', 'id')).resolves.toBe('old')
    await expect(decryptStored('app', 'p', 'id')).resolves.toBe('new')
  })

  it('basic storage: does not return the old value if another call already did', async () => {
    const { storage, encryptStore, decryptStored, decryptStoredFlash } = setup(new MemoryStorage())
    await encryptStore('app', 'p', 'id', 'old')

    const flash = afterNextDecrypt(storage, async () => {
      await decryptStoredFlash('app', 'p', 'id')
      await encryptStore('app', 'p', 'id', 'new')
    })
    await expect(flash.decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('already read')
    await expect(decryptStored('app', 'p', 'id')).resolves.toBe('new')
  })

  it('atomic storage: throws, because it cannot tell who read the old value, and keeps the newer one', async () => {
    const { storage, encryptStore, decryptStored } = setup(new AtomicStorage())
    await encryptStore('app', 'p', 'id', 'old')

    const flash = afterNextDecrypt(storage, () => encryptStore('app', 'p', 'id', 'new'))
    await expect(flash.decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('already read or replaced')
    await expect(decryptStored('app', 'p', 'id')).resolves.toBe('new')
  })
})

describe('decryptStoredFlash does not lose the secret', () => {
  it('when reading also deletes it, still returning it once', async () => {
    const storage = new MemoryStorage()
    const { getCiphertext } = storage
    storage.getCiphertext = async (partition, id) => {
      const value = await getCiphertext.call(storage, partition, id)
      storage.cipherStore = {}
      return value
    }
    const { encryptStore, decryptStoredFlash } = setup(storage)
    await encryptStore('app', 'p', 'id', 'once')
    const results = await Promise.allSettled([1, 2].map(() => decryptStoredFlash('app', 'p', 'id')))
    expect(results.filter(r => r.status === 'fulfilled').map(r => r.value)).toEqual(['once'])
    await expect(decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('Ciphertext not found')
  })

  it('when the second read fails', async () => {
    const { storage, encryptStore, decryptStoredFlash } = setup(new MemoryStorage())
    await encryptStore('app', 'p', 'id', 'once')
    const { getCiphertext } = storage
    let reads = 0
    storage.getCiphertext = async (partition, id) => {
      if (++reads === 2)
        throw new Error('database down')
      return getCiphertext.call(storage, partition, id)
    }
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
    await expect(decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('Ciphertext not found')
  })

  it('when an earlier clear never finishes', async () => {
    const { storage, encryptStore, decryptStoredFlash } = setup(new MemoryStorage())
    await encryptStore('app', 'p', 'id', 'once')
    const { setCiphertext } = storage
    storage.setCiphertext = () => new Promise(() => {})
    decryptStoredFlash('app', 'p', 'id')
    await new Promise(resolve => setTimeout(resolve, 20))
    storage.setCiphertext = setCiphertext
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
  })

  it('when the storage is synchronous', async () => {
    let ciphertext = ''
    const { encryptStore, decryptStoredFlash } = setup({
      getSalt: () => 'stored',
      setSalt: () => {},
      getCiphertext: () => ciphertext,
      setCiphertext: (_p: string, _i: string, value: string) => { ciphertext = value },
    } as any)
    await encryptStore('app', 'p', 'id', 'once')
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
    expect(ciphertext).toBe('')
  })

  it('when an unrelated method has the same name', async () => {
    const { encryptStore, decryptStoredFlash } = setup(Object.assign(new MemoryStorage(), {
      deleteCiphertextIfEqual(this: MemoryStorage) { this.cipherStore = {} },
    }) as any)
    await encryptStore('app', 'p', 'id', 'once')
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
  })

  it('when deleteCiphertextIfEqual deletes without returning true', async () => {
    const storage = new AtomicStorage()
    storage.deleteCiphertextIfEqual = async () => {
      storage.cipherStore = {}
      return undefined as any
    }
    const { encryptStore, decryptStoredFlash } = setup(storage)
    await encryptStore('app', 'p', 'id', 'once')
    await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
  })
})

describe('decryptStoredFlash across servers', () => {
  it('returns the secret once when only the atomic delete can tell who was first', async () => {
    const first = new AtomicStorage()
    const second = new AtomicStorage()
    second.saltStore = first.saltStore
    second.cipherStore = first.cipherStore
    await setup(first).encryptStore('app', 'p', 'id', 'once')

    const results = await Promise.allSettled([first, second].map(storage => setup(storage).decryptStoredFlash('app', 'p', 'id')))
    expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1)
  })
})

describe('storage that never returned its salts', () => {
  it.each([['undefined'], ['null'], ['']])('the shash README recipe still decrypts data made with %j', async (text) => {
    // Published versions encrypted with a hash of whatever getSalt returned.
    const ciphertext = await new AesGcmEncrypter().encrypt('pt', hasher(`${text}appp`))
    const storage = new MemoryStorage()
    await expect(setup(storage).decrypt('app', 'p', 'id', ciphertext)).rejects.toThrowError('github.com/NamesMT/shash#recover')

    storage.getSalt = async () => '-'
    const old = new SEncrypt(storage, input => hasher(text + input.slice(1)), new AesGcmEncrypter())
    await expect(old.decrypt('app', 'p', 'id', ciphertext)).resolves.toBe('pt')
  })
})

it('decryptStoredFlash works when `atomic` is set but the method is missing', async () => {
  const { encryptStore, decryptStoredFlash } = setup(Object.assign(new MemoryStorage(), { atomic: true }))
  await encryptStore('app', 'p', 'id', 'once')
  await expect(decryptStoredFlash('app', 'p', 'id')).resolves.toBe('once')
  await expect(decryptStoredFlash('app', 'p', 'id')).rejects.toThrowError('Ciphertext not found')
})
