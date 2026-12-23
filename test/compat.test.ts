import { createHash } from 'node:crypto'
import { SEncrypt } from '#src/index.js'
import { describe, expect, it } from 'vitest'
// Written by the published versions named in each row. Never regenerate: users hold values like these.
import rows from './fixtures/published-ciphertexts.json'
import { AesGcmEncrypter } from './utils/encrypter/aes-gcm'

const sha256 = (input: string) => createHash('sha256').update(input).digest('hex')

describe('ciphertexts from published versions', () => {
  it.each(rows)('sencrypt $sencrypt with shash $shash: $partition/$id', async ({ appSalt, partition, id, plaintext, storedSalt, ciphertext }) => {
    let stored = ciphertext
    const { decrypt, decryptStored, decryptStoredFlash } = new SEncrypt({
      getSalt: async (p, i) => p === partition && i === id ? storedSalt : undefined,
      setSalt: async () => { throw new Error('An existing salt must not be written') },
      getCiphertext: async () => stored,
      setCiphertext: async (_p, _i, value) => { stored = value },
    }, sha256, new AesGcmEncrypter())

    // Some rows were written with a missing app salt; they must stay readable.
    const salt = appSalt as string
    await expect(decrypt(salt, partition, id, ciphertext)).resolves.toBe(plaintext)
    await expect(decryptStored(salt, partition, id)).resolves.toBe(plaintext)
    await expect(decryptStoredFlash(salt, partition, id)).resolves.toBe(plaintext)
    expect(stored).toBe('')
  })
})
