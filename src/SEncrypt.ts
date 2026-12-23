/**
 * @module SEncrypt
 */

import type { SHashStorageInterface } from '@namesmt/shash'
import { SHash } from '@namesmt/shash'
import { validParams } from './utils'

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
 */
export class SEncrypt {
  private shash: SHash

  constructor(private storage: SEncryptStorageInterface, private hasher: (input: string) => string | Promise<string>, private encrypter: SEncryptEncrypterInterface) {
    this.shash = new SHash(this.storage, this.hasher)
  }

  /**
   * Encrypts plaintext into ciphertext, secured with a hash key created from the given salt, partition and id.
   */
  encrypt = async (salt: string, partition: string, id: string, plaintext: string): Promise<string> => {
    const cKey = await this.shash.getHash(salt, partition, id)

    validParams(plaintext)

    return await this.encrypter.encrypt(plaintext, cKey)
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
    const cKey = await this.shash.getExistHash(salt, partition, id)
    if (cKey === undefined)
      throw new Error(`Salt not found for partition ${partition} and id ${id}. If this storage never returned salts, see https://github.com/NamesMT/shash#recover-data-made-without-a-stored-salt`)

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
      const ciphertext = await this.storage.getCiphertext(partition, id)
      if (!ciphertext)
        throw new Error(`Ciphertext not found for partition ${partition} and id ${id}`)

      const plaintext = await this.decrypt(salt, partition, id, ciphertext)

      if (!await this.clearStored(partition, id, ciphertext, returnedByOthers))
        throw new Error(`Ciphertext not found for partition ${partition} and id ${id}: it was already read or replaced`)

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
