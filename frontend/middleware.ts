import { rewrite } from '@vercel/functions/middleware'

declare const process: { env: Record<string, string | undefined> }

// Runs on Vercel only: forwards /api to the backend, so the browser sees one site and cookies stay first-party.
export const config = { matcher: '/api/:path*' }

const BACKEND = 'https://codelens-ai-ab9j.onrender.com' // public address; BACKEND_URL overrides it

const fail = (detail: string) => new Response(JSON.stringify({ detail }), { status: 503, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })

export default function middleware(request: Request): Response {
  const secret = process.env.PROXY_SECRET?.trim() ?? ''
  let backend: URL
  try { backend = new URL(process.env.BACKEND_URL?.trim() || BACKEND) } catch { return fail('The site is not connected to its backend yet.') }
  if (backend.protocol !== 'https:') return fail('The site is not connected to its backend yet.')
  const url = new URL(request.url)
  const target = new URL(backend.origin)
  target.pathname = url.pathname
  target.search = url.search
  const headers = new Headers(request.headers)
  // Always overwrite: a visitor must not be able to choose these values.
  // Without a secret the backend ignores them, and all visitors share one login limit.
  headers.set('x-codelens-proxy', secret.length >= 32 ? secret : '')
  headers.set('x-codelens-ip', request.headers.get('x-real-ip') ?? 'unknown')
  return rewrite(target, { request: { headers } })
}
