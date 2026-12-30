export function backoffMs(attempts: number) {
  return Math.min(7_200_000, 30_000 * 4 ** (attempts - 1))
}

export function applyAuthHeader(headers: Headers, raw: string) {
  const separator = raw.indexOf(':')
  if (separator > 0) headers.set(raw.slice(0, separator).trim(), raw.slice(separator + 1).trim())
}
