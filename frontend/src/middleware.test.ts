// @vitest-environment node
import { afterEach, expect, test, vi } from 'vitest'
import middleware, { config } from '../middleware'

const SECRET = 's'.repeat(40)
const run = (url: string, headers: Record<string, string> = {}) => middleware(new Request(url, { headers }))
const on = (backend = 'https://back.example', secret = SECRET) => { vi.stubEnv('BACKEND_URL', backend); vi.stubEnv('PROXY_SECRET', secret) }
afterEach(() => vi.unstubAllEnvs())

test('forwards the path and query to the backend only', () => {
  on('https://back.example/ignored/')
  expect(config.matcher).toBe('/api/:path*')
  const r = run('https://site.vercel.app/api/reports/x?format=pdf&download=true')
  expect(r.headers.get('x-middleware-rewrite')).toBe('https://back.example/api/reports/x?format=pdf&download=true')
})
test('a path cannot redirect the proxy to another host', () => {
  on()
  for (const p of ['/api//evil.example/x', '/api/@evil.example', '/api/..//evil.example', '//evil.example/api'])
    expect(new URL(run('https://site.vercel.app' + p).headers.get('x-middleware-rewrite')!).host).toBe('back.example')
})
test('visitor-supplied proxy headers are overwritten and cookies pass through', () => {
  on()
  const r = run('https://site.vercel.app/api/x', { 'x-codelens-ip': '1.1.1.1', 'x-codelens-proxy': 'fake', 'x-real-ip': '9.9.9.9', cookie: 'a=b', origin: 'https://site.vercel.app' })
  const h = (k: string) => r.headers.get('x-middleware-request-' + k)
  expect([h('x-codelens-ip'), h('x-codelens-proxy'), h('cookie'), h('origin')]).toEqual(['9.9.9.9', SECRET, 'a=b', 'https://site.vercel.app'])
})
test('works without settings and never forwards a forged or short secret', () => {
  for (const s of ['', 'short']) {
    on('', s)
    const r = run('https://site.vercel.app/api/health', { 'x-codelens-proxy': 'f'.repeat(40) })
    expect(r.headers.get('x-middleware-rewrite')).toBe('https://codelens-ai-ab9j.onrender.com/api/health')
    expect(r.headers.get('x-middleware-request-x-codelens-proxy')).toBe('')
  }
})
test.each(['http://back.example', 'nonsense'])('refuses bad backend %s', (b) => {
  on(b)
  expect(run('https://site.vercel.app/api/health').status).toBe(503)
})
