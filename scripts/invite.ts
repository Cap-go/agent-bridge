// Run interactively. Only the new single-use invite goes to stdout.
const origin = new URL(Bun.argv[2] ?? '')
const key = Bun.env.HUB_ADMIN_TOKEN
if (origin.protocol !== 'https:' || origin.username || origin.password || !key || key.length < 32)
  throw new Error('Provide the HTTPS Worker origin and set HUB_ADMIN_TOKEN securely.')
const response = await fetch(new URL('/admin/mahilo/invites', origin.origin), {
  method: 'POST', redirect: 'error',
  headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' },
  body: JSON.stringify({ max_uses: 1, expires_in_hours: 24 }),
})
if (!response.ok) throw new Error('Invite creation failed with HTTP ' + response.status)
const result = await response.json() as { invite_token: string }
if (!result.invite_token?.startsWith('mhinv_')) throw new Error('Invalid response')
console.log(result.invite_token)
