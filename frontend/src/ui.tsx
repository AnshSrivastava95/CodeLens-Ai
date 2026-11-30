import type { ReactNode } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
import { Link } from 'react-router-dom'
import type { Finding, Severity } from './api'

export const SEV: Record<Severity, string> = { critical: '#ff5c7a', high: '#ff9f5a', medium: '#ffd95e', low: '#93a3cf' }
export const SOURCE = { static: 'Static analysis', ml: 'ML prediction', combined: 'Static + ML' }
export const pct = (v?: number | null) => (v == null ? 'n/a' : `${(v * 100).toFixed(1)}%`)
export const num = (v?: number | null) => (v == null ? 'n/a' : v.toFixed(3))
export const when = (s?: string) => (s ? new Date(/Z|[+-]\d\d:\d\d$/.test(s) ? s : s + 'Z').toLocaleString() : 'n/a')

export const Logo = () => (
  <Link to="/" aria-label="CodeLens X home" className="flex items-center gap-2.5 font-display text-xl font-bold tracking-tight text-white">
    <svg width="30" height="30" viewBox="0 0 30 30" fill="none" aria-hidden="true" style={{ filter: 'drop-shadow(0 0 8px #5ef0ff88)' }}>
      <circle cx="13" cy="13" r="10.5" stroke="#5ef0ff" strokeWidth="2" /><path d="m9 9 8 8m0-8-8 8" stroke="#a78bff" strokeWidth="2.5" strokeLinecap="round" /><path d="m21 21 7 7" stroke="#5ef0ff" strokeWidth="2.5" strokeLinecap="round" />
    </svg>CodeLens X
  </Link>
)
export const Page = ({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) => (
  <div className="page mx-auto max-w-[92rem] space-y-5 p-4 md:p-8">
    <div className="flex flex-wrap items-center justify-between gap-3"><h1 className="min-w-0 text-3xl break-words md:text-4xl">{title}</h1>{actions}</div>
    {children}
  </div>
)
export const ErrorBox = ({ message }: { message: string }) => (
  <div role="alert" className="flex gap-3 rounded-xl border border-[#ff5c7a66] bg-[#ff4d6d1a] p-4 text-sm text-[#ffc2cd]">
    <AlertTriangle size={18} className="shrink-0" />{message}
  </div>
)
export const Loading = () => <p className="muted flex items-center gap-2"><Loader2 size={16} className="animate-spin text-cy" />Loading</p>
export const Badge = ({ s }: { s: Severity }) => (
  <span className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium capitalize" style={{ color: SEV[s], background: SEV[s] + '1f' }}>
    <span className="size-1.5 rounded-full bg-current" />{s}</span>
)
export const Warnings = ({ items }: { items: string[] }) => items.length === 0 ? null : (
  <ul className="space-y-1 rounded-xl border border-[#ffd95e33] bg-[#ffd95e0d] p-3 text-sm text-[#ffe9a3]">{items.map((w) => <li key={w}>{w}</li>)}</ul>
)
export const FindingRow = ({ f, onSelect }: { f: Finding; onSelect?: () => void }) => (
  <li className="-mx-3 rounded-xl px-3 py-3.5 transition-colors hover:bg-[#8f6bff14]">
    <div className="flex flex-wrap items-center gap-2.5"><Badge s={f.severity} />
      <Link className="font-medium text-[#f3f5ff] hover:text-cy" to={`/findings/${f.finding_id}`}>{f.title}</Link></div>
    <p className="muted mt-1.5">
      {f.cwe_id ?? 'No CWE assigned'}, {SOURCE[f.detection_source]}, confidence {f.confidence.toFixed(2)},{' '}
      {onSelect ? <button className="cursor-pointer text-cy hover:underline" onClick={onSelect}>line {f.start_line}</button>
        : <span className="font-mono break-all">{f.file_path}:{f.start_line}</span>}
    </p>
    <p className="mt-1 text-sm">{f.description}</p>
  </li>
)
export const Snippet = ({ f }: { f: Finding }) => (
  <pre className="code">{f.code_snippet.split('\n').map((l, i) => {
    const n = f.snippet_start + i
    const hot = n >= f.start_line && n <= f.end_line
    return <div key={n} data-hot={hot} className={hot ? (f.detection_source === 'ml' ? 'ml-line' : 'vuln-line') : 'border-l-[3px] border-transparent'}>
      <span className="mr-5 inline-block w-12 text-right text-[#7683b0] select-none">{n}</span>{l || ' '}</div>
  })}</pre>
)
