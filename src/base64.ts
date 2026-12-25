// Both are missing in some supported runtimes, such as Node 22 and 24.
const nativeToBase64: ((this: Uint8Array) => string) | undefined = Uint8Array.prototype.toBase64
const nativeFromBase64: ((base64: string) => Uint8Array<ArrayBuffer>) | undefined = Uint8Array.fromBase64?.bind(Uint8Array)

/** Divisible by 3, so that only the last chunk is padded. */
const CHUNK_SIZE = 12288

export function toBase64(bytes: Uint8Array<ArrayBuffer>): string {
  if (nativeToBase64)
    return nativeToBase64.call(bytes)

  // eslint-disable-next-line node/prefer-global/buffer -- an import would break other runtimes
  const NodeBuffer = globalThis.Buffer
  if (typeof NodeBuffer?.from === 'function')
    return NodeBuffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64')

  let base64 = ''
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE)
    base64 += btoa(String.fromCharCode.apply(undefined, bytes.subarray(i, i + CHUNK_SIZE) as unknown as number[]))
  return base64
}

/** Returns `undefined` unless `base64` is exactly what `toBase64` writes, so each value has only one accepted form. */
export function fromBase64(base64: string): Uint8Array<ArrayBuffer> | undefined {
  let bytes: Uint8Array<ArrayBuffer>
  try {
    bytes = nativeFromBase64 ? nativeFromBase64(base64) : decode(base64)
  }
  catch {
    return
  }

  // The length rules out whitespace and missing padding, the last group rules out stray bits.
  const lastGroup = bytes.subarray(Math.floor((bytes.length - 1) / 3) * 3)
  if (bytes.length === 0 || base64.length !== Math.ceil(bytes.length / 3) * 4 || !base64.endsWith(toBase64(lastGroup)))
    return
  return bytes
}

function decode(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++)
    bytes[i] = binary.charCodeAt(i)
  return bytes
}
