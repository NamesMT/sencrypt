/**
 * The v2 value format: `sencrypt:v2:<key name>:<iv>:<ciphertext and tag>`.
 * Never change what is derived or authenticated here, stored values depend on it.
 */

import type { SEncryptStorageInterface } from './SEncrypt'
import { fromBase64, toBase64 } from './base64'
import { validParams } from './utils'

export interface SEncryptV2Options {
  /**
   * Name of the key that new values are encrypted with.
   */
  current: string

  /**
   * App secrets by name, each made from at least 32 random bytes, for example hex or base64.
   * Keep a key for as long as any value made with it exists.
   *
   * A name is stored in each value, and has up to 64 letters, digits, `_` or `-`.
   */
  keys: Record<string, string>

  /**
   * Format of new values. Use `'v1'` until every process that reads the storage has these options.
   *
   * @default 'v2'
   */
  write?: 'v1' | 'v2'

  /**
   * Set to `false` once no v1 values are left. Until then, someone who can write to
   * the database can still move old v1 values between records.
   *
   * @default true
   */
  readV1?: boolean
}

const MARKER = 'sencrypt:v2:'
const KEY_NAME = /^[\w-]{1,64}$/
const MIN_SECRET_BYTES = 32

const encoder = new TextEncoder()

export function isV2(ciphertext: unknown): ciphertext is string {
  return typeof ciphertext === 'string' && ciphertext.startsWith(MARKER)
}

export class V2 {
  readonly write: 'v1' | 'v2'
  readonly readV1: boolean
  #current: string
  /** A Map, so that names like `__proto__` are ordinary names. Private, so that logging an instance shows no secrets. */
  #keys: Map<string, string>

  // Errors here never quote the options: a secret may be in the wrong place.
  constructor(private storage: SEncryptStorageInterface, options: SEncryptV2Options) {
    const { current, keys, write = 'v2', readV1 = true } = options

    if (storage.atomic !== true || typeof storage.setSaltIfAbsent !== 'function' || typeof storage.deleteCiphertextIfEqual !== 'function')
      throw new Error('The v2 format needs an `atomic` storage')
    if (write !== 'v1' && write !== 'v2')
      throw new Error('`write` must be \'v1\' or \'v2\'')
    if (typeof readV1 !== 'boolean')
      throw new Error('`readV1` must be a boolean')
    if (write === 'v1' && !readV1)
      throw new Error('`readV1: false` cannot be used with `write: \'v1\'`')

    this.#keys = new Map(Object.entries(keys ?? {}))
    for (const [name, secret] of this.#keys) {
      if (!KEY_NAME.test(name))
        throw new Error('A key name must have 1 to 64 letters, digits, "_" or "-"')
      if (typeof secret !== 'string' || !secret.isWellFormed() || encoder.encode(secret).length < MIN_SECRET_BYTES)
        throw new Error(`Every secret in \`keys\` must be a string of at least ${MIN_SECRET_BYTES} bytes`)
    }
    if (!this.#keys.has(current))
      throw new Error('`current` must be a name in `keys`')

    this.#current = current
    this.write = write
    this.readV1 = readV1
  }

  isCurrent(ciphertext: string): boolean {
    return ciphertext.startsWith(`${MARKER}${this.#current}:`)
  }

  async encrypt(partition: string, id: string, plaintext: string): Promise<string> {
    validRecord(partition, id)
    validParams(plaintext)
    if (!plaintext.isWellFormed())
      throw new Error('Plaintext must be well-formed Unicode')

    const salt: unknown = await this.storage.getSalt(partition, id)
      || await this.storage.setSaltIfAbsent!(partition, id, crypto.randomUUID())
    if (typeof salt !== 'string' || !salt)
      throw new Error('setSaltIfAbsent must return the stored salt')

    const key = await deriveKey(this.#keys.get(this.#current)!, salt, partition, id, 'encrypt')
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const encrypted = await crypto.subtle.encrypt(algorithm(iv, this.#current, partition, id), key, encoder.encode(plaintext))

    return `${MARKER}${this.#current}:${toBase64(iv)}:${toBase64(new Uint8Array(encrypted))}`
  }

  /** Returns `undefined` when there is no stored salt. */
  async decrypt(partition: string, id: string, ciphertext: string): Promise<string | undefined> {
    validRecord(partition, id)

    const parts = ciphertext.slice(MARKER.length).split(':')
    const [name] = parts
    const iv = fromBase64(parts[1] ?? '')
    const encrypted = fromBase64(parts[2] ?? '')
    if (parts.length !== 3 || !KEY_NAME.test(name) || iv?.length !== 12 || !encrypted)
      throw new Error('Invalid v2 ciphertext')

    const secret = this.#keys.get(name)
    if (secret === undefined)
      throw new Error(`Unknown key name "${name}": add its secret to \`keys\``)

    const salt = await this.storage.getSalt(partition, id)
    if (!salt)
      return

    const key = await deriveKey(secret, salt, partition, id, 'decrypt')
    let decrypted: ArrayBuffer
    try {
      decrypted = await crypto.subtle.decrypt(algorithm(iv, name, partition, id), key, encrypted)
    }
    catch (cause) {
      throw new Error('Decrypt failed', { cause })
    }
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(decrypted)
  }
}

function validRecord(partition: string, id: string) {
  validParams(partition, id)
  // UTF-8 turns every lone surrogate into the same character, which would make different ids equal.
  if (!partition.isWellFormed() || !id.isWellFormed())
    throw new Error('Partition and id must be well-formed Unicode')
}

function algorithm(iv: Uint8Array<ArrayBuffer>, keyName: string, partition: string, id: string) {
  return { name: 'AES-GCM', iv, additionalData: fields('sencrypt:v2', keyName, partition, id) }
}

async function deriveKey(secret: string, salt: string, partition: string, id: string, usage: 'encrypt' | 'decrypt') {
  const material = await crypto.subtle.importKey('raw', encoder.encode(secret), 'HKDF', false, ['deriveKey'])
  return await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(salt), info: fields('sencrypt:v2:key', partition, id) },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  )
}

/** Joins the fields, each as its UTF-8 bytes after their count (32-bit big-endian). */
function fields(...values: string[]): Uint8Array<ArrayBuffer> {
  const encoded = values.map(value => encoder.encode(value))
  const joined = new Uint8Array(encoded.reduce((size, bytes) => size + 4 + bytes.length, 0))
  const view = new DataView(joined.buffer)
  let offset = 0
  for (const bytes of encoded) {
    view.setUint32(offset, bytes.length)
    joined.set(bytes, offset + 4)
    offset += 4 + bytes.length
  }
  return joined
}
