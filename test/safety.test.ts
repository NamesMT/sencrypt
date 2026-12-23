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
