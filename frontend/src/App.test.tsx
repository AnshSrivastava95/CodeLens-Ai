import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { expect, test, vi } from 'vitest'
import App from './App'
import { AuthProvider } from './auth'
import type { Finding } from './api'

vi.mock('./CodeEditor', () => ({
  default: ({ value, onChange, findings }: { value: string; onChange: (v: string) => void; findings: Finding[] }) => (
    <><textarea aria-label="editor" value={value} onChange={(e) => onChange(e.target.value)} /><output data-testid="marks">{findings.map((f) => f.start_line).join()}</output></>),
}))

const finding: Finding = {
  finding_id: 'f1', scan_id: 's1', rule_id: 'CLX-GETS', severity: 'critical', confidence: 0.95, confidence_kind: 'rule-author estimate',
  cwe_id: 'CWE-242', cwe_name: 'Dangerous function', title: 'Use of gets()', description: 'unbounded', file_path: 'a.c', language: 'c',
  start_line: 3, end_line: 3, snippet_start: 1, code_snippet: 'a\nb\ngets(s);\nd', detection_source: 'static', limitations: 'heuristic',
  evidence: [{ type: 'static', tool: 'tree-sitter rules', detail: 'x' }],
  remediation: { why_unsafe: 'w', attack_scenario: 'long line', example_unsafe: 'gets(b)', safer_alternative: 'fgets(b)', explanation: 'bounded', limitations: 'l', notice: 'A developer must review it.', reference: 'https://cwe.mitre.org/', secure_coding: 'CERT' },
}
const scan = { id: 's1', name: 'a.c', language: 'c', files: 1, lines: 4, duration_ms: 1, score: 76, warnings: ['ML model unavailable'], created_at: '2026-01-01T00:00:00', report_id: 'r1', finding_count: 1, functions: [] }
const me = { id: 'u1', email: 'a@example.com', name: 'Asha', is_admin: false, created_at: '2026-01-01T00:00:00' }
const routes: Record<string, unknown> = {
  '/api/auth/me': me,
  '/api/analytics/summary': { total_scans: 7, total_findings: 1, severity: { critical: 1 }, cwe: {}, score: 76, score_formula: 'formula text', recent: [scan] },
  '/api/models/status': { available: { baseline: false }, analyzers: { semgrep: true }, metrics: {}, runs: [] },
  '/api/datasets/status': { datasets: [{ name: 'Synth', version: '1', synthetic: true, license: 'x', origin: 'y', status: 'generated', splits: { train: { records: 10, vulnerable: 5 } } }] },
  '/api/findings/f1': finding, '/api/findings': { total: 1, items: [finding], cwes: ['CWE-242'] }, '/api/reports': [scan],
  '/api/analyze': { scan, report_id: 'r1', findings: [finding], disclaimer: 'needs review' },
}
const mock = (over: Record<string, unknown> = {}, status = 200) => {
  const f = vi.fn(async (url: string, _init?: RequestInit) => new Response(JSON.stringify({ ...routes, ...over }[url.split('?')[0]] ?? null), { status: url.startsWith('/api/auth/me') && status !== 401 ? 200 : status }))
  vi.stubGlobal('fetch', f)
  return f
}
const open = (path: string) => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>)

test('landing page renders and links to the analyzer', () => {
  mock(); open('/')
  expect(screen.getByRole('link', { name: /get started/i })).toHaveAttribute('href', '/analyze')
})
test('dashboard shows data and the score formula', async () => {
  mock(); open('/dashboard')
  expect(await screen.findByText('7')).toBeInTheDocument()
  expect(screen.getByText(/formula text/)).toBeInTheDocument()
})
test('navigation', async () => {
  mock(); open('/dashboard')
  await userEvent.click(await screen.findByRole('link', { name: 'Datasets' }))
  expect(await screen.findByText('Synthetic')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('link', { name: 'Reports' }))
  expect(await screen.findByRole('link', { name: 'pdf' })).toHaveAttribute('href', '/api/reports/r1?format=pdf&download=true')
})
test('editor: analyze sends the code, marks lines, and goes stale on edit', async () => {
  const f = mock(); open('/analyze')
  const ed = await screen.findByLabelText('editor')
  await userEvent.clear(ed)
  expect(screen.getByRole('button', { name: 'Analyze' })).toBeDisabled()
  await userEvent.type(ed, 'int x;')
  await userEvent.click(screen.getByRole('button', { name: 'Analyze' }))
  expect(await screen.findByText('Use of gets()')).toBeInTheDocument()
  expect(JSON.parse(String(f.mock.calls.at(-1)![1]!.body)).code).toBe('int x;')
  expect(screen.getByTestId('marks')).toHaveTextContent('3')
  expect(screen.getByText('ML model unavailable')).toBeInTheDocument()
  await userEvent.type(ed, '!')
  expect(screen.getByTestId('marks')).toBeEmptyDOMElement()
})
test('API rejection is shown', async () => {
  mock({ '/api/analyze': { detail: 'The source is empty.' } }, 422); open('/analyze')
  await userEvent.click(await screen.findByRole('button', { name: 'Analyze' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('The source is empty.')
})
test.each(['/dashboard', '/findings', '/findings/f1', '/models', '/datasets', '/reports'])('%s reports an unreachable backend', async (p) => {
  vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('x') })); open(p)
  expect((await screen.findAllByRole('alert'))[0]).toHaveTextContent(/cannot reach the backend/i)
})
test('finding detail highlights only the vulnerable line and labels the suggestion', async () => {
  mock(); const { container } = open('/findings/f1')
  expect(await screen.findByText('A developer must review it.')).toBeInTheDocument()
  expect([...container.querySelectorAll('[data-hot=true]')].map((e) => e.textContent)).toEqual(['3gets(s);'])
})
test('filters are sent to the API', async () => {
  const f = mock(); open('/findings')
  await screen.findByText('Use of gets()')
  await userEvent.selectOptions(screen.getByLabelText('Severity'), 'high')
  expect(f.mock.calls.at(-1)![0]).toContain('severity=high')
})
test('models page states when nothing is trained', async () => {
  mock(); open('/models')
  expect(await screen.findByText(/no model has been trained/i)).toBeInTheDocument()
})

const guest = (over: Record<string, () => Response> = {}) => {
  const f = vi.fn(async (url: string, _init?: RequestInit) => url === '/api/health' ? new Response('{}') : over[url]?.() ?? new Response('{"detail":"Please log in."}', { status: 401 }))
  vi.stubGlobal('fetch', f)
  return f
}
test.each(['/dashboard', '/analyze', '/findings', '/findings/f1', '/models', '/datasets', '/reports', '/account'])('%s sends guests to login', async (p) => {
  guest(); open(p)
  expect(await screen.findByRole('button', { name: 'Log in' })).toBeInTheDocument()
})
test('login sends credentials with the CSRF header and returns to the requested page', async () => {
  const f = guest({ '/api/auth/login': () => new Response(JSON.stringify(me)), '/api/reports': () => new Response('[]') })
  open('/reports')
  await userEvent.type(await screen.findByLabelText('Email'), 'a@example.com')
  await userEvent.type(screen.getByLabelText('Password'), 'correct horse 9')
  await userEvent.click(screen.getByRole('button', { name: 'Log in' }))
  expect(await screen.findByText(/no reports yet/i)).toBeInTheDocument()
  const init = f.mock.calls.find((c) => c[0] === '/api/auth/login')![1]!
  expect(JSON.parse(String(init.body))).toEqual({ email: 'a@example.com', password: 'correct horse 9' })
  expect((init.headers as Record<string, string>)['X-CodeLens']).toBe('1')
})
test('a rejected login shows the reason', async () => {
  guest({ '/api/auth/login': () => new Response('{"detail":"Wrong email or password."}', { status: 401 }) }); open('/login')
  await userEvent.type(await screen.findByLabelText('Email'), 'a@example.com')
  await userEvent.type(screen.getByLabelText('Password'), 'x')
  await userEvent.click(screen.getByRole('button', { name: 'Log in' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Wrong email or password.')
})
test('logout returns to login', async () => {
  mock({ '/api/auth/logout': { ok: true } }); open('/dashboard')
  await userEvent.click(await screen.findByRole('button', { name: 'Log out' }))
  expect(await screen.findByRole('button', { name: 'Log in' })).toBeInTheDocument()
})
test('an expired session returns to login', async () => {
  guest({ '/api/auth/me': () => new Response(JSON.stringify(me)) }); open('/reports')
  expect(await screen.findByRole('button', { name: 'Log in' })).toBeInTheDocument()
})
test.each([[false, 0], [true, 3]])('training buttons with is_admin=%s', async (is_admin, n) => {
  mock({ '/api/auth/me': { ...me, is_admin } }); open('/models')
  await screen.findByText(/no model has been trained/i)
  expect(screen.queryAllByRole('button', { name: 'Train' })).toHaveLength(n)
})
