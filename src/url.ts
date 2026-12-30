export function validateTargetUrl(value: string) {
  const url = URL.parse(value)
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.port || url.hash) return null
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(url.hostname) || /\.(internal|local|localhost)$/.test(url.hostname)) return null
  return url.href
}

export function permitted(value: string, hosts = '') {
  const target = validateTargetUrl(value)
  return !!target && hosts.split(',').some(host => host.trim().toLowerCase() === new URL(target).hostname)
}
