/**
 * @module SEncrypt
 */

import type { SHashStorageInterface } from '@namesmt/shash'
import type { SEncryptV2Options } from './v2'
import { SHash } from '@namesmt/shash'
import { validParams } from './utils'
import { isV2, V2 } from './v2'

export interface SEncryptStorageInterface extends SHashStorageInterface {
  /**
   * Get ciphertext stored in the given partition and id.
   */
  getCiphertext: (partition: string, id: string) => Promise<string | undefined>

  /**
   * Set (store) ciphertext into the given partition and id.
   */
  setCiphertext: (partition: string, id: string, ciphertext: string) => Promise<void>

  /**
   * Set to `true` if both `setSaltIfAbsent` and `deleteCiphertextIfEqual` are implemented, otherwise they are never called.  
   * Needed when several processes share the storage.
   */
  atomic?: boolean

  /**
   * Atomically delete the stored ciphertext only if it still equals `ciphertext`.
   * Return `true` if this call deleted it, `false` if it was already gone or different.
   */
  deleteCiphertextIfEqual?: (partition: string, id: string, ciphertext: string) => Promise<boolean>

  /**
   * Only needed for `rotate`. Atomically store `replacement` only if the stored ciphertext still equals `ciphertext`.
   * Return `true` if this call replaced it, `false` if it was already gone or different.
   */
  replaceCiphertextIfEqual?: (partition: string, id: string, ciphertext: string, replacement: string) => Promise<boolean>
}

export interface SEncryptEncrypterInterface {
  /**
   * Encrypts plaintext into a ciphertext with the supplied password.
   */
  encrypt: (plaintext: string, password: string) => Promise<string>

  /**
   * Decrypts ciphertext back into plaintext with the supplied password.
   */
  decrypt: (ciphertext: string, password: string) => Promise<string>
}

/** For each running `decryptStoredFlash`, the ciphertexts that other calls returned since it started. */
const flashes = new WeakMap<object, Map<string, Set<Set<string>>>>()

/**
 * Main entry of the module, create your SEncrypt helpers with this class.
 * 
 * @param storage - The storage interface, implementing SEncryptStorageInterface.
 * @param hasher - The hashing algorithm, which should return a string.
 * @param encrypter - The encryption algorithm, which should return a string.
 * @param v2 - Experimental. Turns on the v2 format, which binds each value to its partition and id. It uses its own
 * algorithms and secrets; the hasher, the encrypter and the `salt` arguments are then only used for v1 values.
 */
export class SEncrypt {
  private shash: SHash
  private v2?: V2

  constructor(private storage: SEncryptStorageInterface, private hasher: (input: string) => string | Promise<string>, private encrypter: SEncryptEncrypterInterface, v2?: SEncryptV2Options) {
    this.shash = new SHash(this.storage, this.hasher)
    if (v2 !== undefined)
      this.v2 = new V2(this.storage, v2)
  }

  /**
   * Encrypts plaintext into ciphertext, secured with a hash key created from the given salt, partition and id.
   */
  encrypt = async (salt: string, partition: string, id: string, plaintext: string): Promise<string> => {
    if (this.v2?.write === 'v2')
      return await this.v2.encrypt(partition, id, plaintext)

    const cKey = await this.shash.getHash(salt, partition, id)

    validParams(plaintext)

    const encrypted = await this.encrypter.encrypt(plaintext, cKey)
    if (this.v2 && isV2(encrypted))
      throw new Error('The encrypter returned a value that would be read as v2')

    return encrypted
  }

  /**
   * Encrypts plaintext into ciphertext, secured with a hash key created from the given salt, partition and id.  
   * Also stores the ciphertext into the storage.
   */
  encryptStore = async (salt: string, partition: string, id: string, plaintext: string): Promise<string> => {
    const encrypted = await this.encrypt(salt, partition, id, plaintext)

    await this.storage.setCiphertext(partition, id, encrypted)

    return encrypted
  }

  /**
   * Decrypts a ciphertext that was secured with a hash key created from the given salt, partition and id, back into plaintext.
   * 
   * Throws when there is no stored salt; decrypting never creates one.
   */
  decrypt = async (salt: string, partition: string, id: string, ciphertext: string): Promise<string> => {
    if (this.v2 && isV2(ciphertext)) {
      const plaintext = await this.v2.decrypt(partition, id, ciphertext)
      if (plaintext === undefined)
        throw saltNotFound(partition, id)
      return plaintext
    }

    if (this.v2?.readV1 === false)
      throw new Error('Not a v2 ciphertext, and `readV1` is false')

    const cKey = await this.shash.getExistHash(salt, partition, id)
    if (cKey === undefined)
      throw saltNotFound(partition, id)

    validParams(ciphertext)

    return await this.encrypter.decrypt(ciphertext, cKey)
  }

  /**
   * Retrieves the ciphertext from the storage, then,  
   * Decrypts a ciphertext that was secured with a hash key created from the given salt, partition and id, back into plaintext.  
   */
  decryptStored = async (salt: string, partition: string, id: string): Promise<string> => {
    const ciphertext = await this.storage.getCiphertext(partition, id)

    if (!ciphertext) {
      throw new Error(`Ciphertext not found for partition ${partition} and id ${id}`)
    }

    return await this.decrypt(salt, partition, id, ciphertext)
  }

  /**
   * Retrieves the ciphertext from the storage, then,  
   * Decrypts a ciphertext that was secured with a hash key created from the given salt, partition and id, back into plaintext.  
   * 
   * After successful decryption, the ciphertext is deleted from the storage.
   * 
   * Throws when another call already returned it. Across processes this needs an `atomic` storage.
   */
  decryptStoredFlash = async (salt: string, partition: string, id: string): Promise<string> => {
    let calls = flashes.get(this.storage)
    if (!calls)
      flashes.set(this.storage, calls = new Map())

    const key = JSON.stringify([partition, String(id)])
    let running = calls.get(key)
    if (!running)
      calls.set(key, running = new Set())

    const returnedByOthers = new Set<string>()
    running.add(returnedByOthers)

    try {
      let ciphertext = await this.storage.getCiphertext(partition, id)
      if (!ciphertext)
        throw new Error(`Ciphertext not found for partition ${partition} and id ${id}`)

      const plaintext = await this.decrypt(salt, partition, id, ciphertext)

      while (!await this.clearStored(partition, id, ciphertext, returnedByOthers)) {
        // After `rotate`, the new ciphertext holds the same secret. Any other new secret must stay.
        const latest: string | undefined = this.v2 && await this.storage.getCiphertext(partition, id)
        if (!latest || latest === ciphertext || await this.decrypt(salt, partition, id, latest) !== plaintext)
          throw new Error(`Ciphertext not found for partition ${partition} and id ${id}: it was already read or replaced`)
        ciphertext = latest
      }

      for (const other of running)
        other.add(ciphertext)

      return plaintext
    }
    finally {
      running.delete(returnedByOthers)
      if (running.size === 0 && calls.get(key) === running)
        calls.delete(key)
    }
  }

  /**
   * Encrypts the stored value again, as v2 with the `current` key. `salt` is only used if the value is still v1.
   * 
   * Returns `true` if this call replaced the value, and `false` if there was nothing to do:
   * it already used the current key, or there is no ciphertext.
   * 
   * Needs the v2 options and a storage with `replaceCiphertextIfEqual`.
   */
  rotate = async (salt: string, partition: string, id: string): Promise<boolean> => {
    if (this.v2?.write !== 'v2')
      throw new Error('rotate needs the v2 options with `write: \'v2\'`')
    if (typeof this.storage.replaceCiphertextIfEqual !== 'function')
      throw new Error('rotate needs a storage with `replaceCiphertextIfEqual`')

    let previous: string | undefined
    while (true) {
      const ciphertext = await this.storage.getCiphertext(partition, id)
      if (!ciphertext || this.v2.isCurrent(ciphertext))
        return false
      if (ciphertext === previous)
        throw new Error('replaceCiphertextIfEqual returned false, but the stored ciphertext did not change')

      const replacement = await this.v2.encrypt(partition, id, await this.decrypt(salt, partition, id, ciphertext))
      const replaced: unknown = await this.storage.replaceCiphertextIfEqual(partition, id, ciphertext, replacement)
      if (typeof replaced !== 'boolean')
        throw new Error('replaceCiphertextIfEqual must return a boolean')
      if (replaced)
        return true

      previous = ciphertext
    }
  }

  /**
   * Returns whether the caller may return the secret.
   */
  private clearStored = async (partition: string, id: string, ciphertext: string, returnedByOthers: Set<string>): Promise<boolean> => {
    if (this.storage.atomic === true && typeof this.storage.deleteCiphertextIfEqual === 'function') {
      const deleted: unknown = await this.storage.deleteCiphertextIfEqual(partition, id, ciphertext)
      if (typeof deleted === 'boolean')
        return deleted
      // It may have deleted the secret anyway, so throwing here could lose it.
    }

    if (returnedByOthers.has(ciphertext))
      return false

    // An empty or failed read proves nothing: some storages delete on read. Only a newer value must stay.
    let current: string | undefined
    try {
      current = await this.storage.getCiphertext(partition, id)
    }
    catch {}
    if (!current || current === ciphertext)
      await this.storage.setCiphertext(partition, id, '')

    return !returnedByOthers.has(ciphertext)
  }
}

function saltNotFound(partition: string, id: string) {
  return new Error(`Salt not found for partition ${partition} and id ${id}. If this storage never returned salts, see https://github.com/NamesMT/shash#recover-data-made-without-a-stored-salt`)
}
