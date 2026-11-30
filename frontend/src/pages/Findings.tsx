import { useState, type ReactNode } from 'react'
import { useParams, useSearchParams } from 'react-router-dom'
import { useApi, type Finding } from '../api'
import { Badge, ErrorBox, FindingRow, Loading, Page, pct, Snippet, SOURCE } from '../ui'

const PAGE = 50

export function Findings() {
  const [params] = useSearchParams()
  const [f, setF] = useState<Record<string, string>>({})
  const [offset, setOffset] = useState(0)
  const q = new URLSearchParams({ limit: String(PAGE), offset: String(offset) })
  Object.entries(f).forEach(([k, v]) => v && q.set(k, v))
  if (params.get('scan_id')) q.set('scan_id', params.get('scan_id')!)
  const { data, error } = useApi<{ total: number; items: Finding[]; cwes: string[] }>(`/findings?${q}`)
  const [cwes, setCwes] = useState<string[]>([])
  if (data && data.cwes.join() !== cwes.join()) setCwes(data.cwes)
  const select = (key: string, label: string, options: [string, string][]) => (
    <select aria-label={label} className="input" value={f[key] ?? ''} onChange={(e) => { setF({ ...f, [key]: e.target.value }); setOffset(0) }}>
      <option value="">{label}: all</option>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  )
  return (
    <Page title="Findings">
      <div className="flex flex-wrap gap-3">
        {select('severity', 'Severity', ['critical', 'high', 'medium', 'low'].map((s) => [s, s]))}
        {select('cwe', 'CWE', cwes.map((c) => [c, c]))}
        {select('language', 'Language', [['c', 'C'], ['cpp', 'C++']])}
        {select('source', 'Detection', Object.entries(SOURCE))}
      </div>
      {error ? <ErrorBox message={error} /> : !data ? <Loading /> : <>
        <p className="muted">{data.total} findings</p>
        {data.items.length === 0 ? <p>No findings match. Change the filters or run a new scan.</p> :
          <ul className="panel !px-5 !py-2">{data.items.map((x) => <FindingRow key={x.finding_id} f={x} />)}</ul>}
        <div className="flex gap-3">
          <button className="btn" disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Previous</button>
          <button className="btn" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>
      </>}
    </Page>
  )
}

const Section = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="panel min-w-0 space-y-3"><h2 className="text-lg">{title}</h2>{children}</section>
)

export function FindingDetail() {
  const { id } = useParams()
  const { data: f, error } = useApi<Finding>(`/findings/${encodeURIComponent(id ?? '')}`)
  if (error) return <Page title="Finding"><ErrorBox message={error} /></Page>
  if (!f) return <Page title="Finding"><Loading /></Page>
  const r = f.remediation
  return (
    <Page title={f.title} actions={<Badge s={f.severity} />}>
      <p className="muted">{f.cwe_id ? `${f.cwe_id} ${f.cwe_name}` : 'No CWE assigned'} · {SOURCE[f.detection_source]} · {f.file_path}:{f.start_line}{f.end_line !== f.start_line && `-${f.end_line}`} · {f.rule_id}</p>
      <Section title="Code"><Snippet f={f} />
        {f.detection_source === 'ml' && <p className="muted">The whole function is marked because the model works on functions, not lines.</p>}</Section>
      <div className="grid gap-5 lg:grid-cols-2">
        <Section title="Explanation"><p>{f.description}</p><p>{r.why_unsafe}</p></Section>
        <Section title="Attack scenario"><p>{r.attack_scenario}</p><p className="muted">Generic to this weakness class; it was not demonstrated on your code.</p></Section>
      </div>
      {r.safer_alternative && <Section title="Safer alternative">
        <p className="text-sm text-amber-200">{r.notice}</p>
        <div className="grid gap-3 lg:grid-cols-2"><div><p className="muted mb-1">Unsafe pattern</p><pre className="code">{r.example_unsafe}</pre></div>
          <div><p className="muted mb-1">Safer pattern</p><pre className="code">{r.safer_alternative}</pre></div></div>
        <p>{r.explanation}</p><p className="muted">Limits of this suggestion: {r.limitations}</p></Section>}
      <Section title="Evidence">{f.evidence.map((e, i) => <div key={i} className="space-y-2 border-l-2 border-[#aab8ff40] pl-3">
        <p className="text-[#f3f5ff]">{e.tool}{e.probability != null && `: ${pct(e.probability)} for function ${e.function} (threshold ${pct(e.threshold)})`}</p>
        <p className="muted">{e.detail}</p>
        {!!e.tokens?.length && <><p className="muted">Features from {e.explanation_model}:</p><ul className="flex flex-wrap gap-2">{e.tokens.map((t) => (
          <li key={t.feature} className="rounded border border-[#aab8ff40] px-2 py-0.5 font-mono text-xs">{t.feature} +{t.contribution.toFixed(2)}{t.lines.length > 0 && ` (line ${t.lines.slice(0, 4).join(', ')})`}</li>))}</ul></>}
      </div>)}</Section>
      <Section title="Confidence and limitations"><p>{f.confidence.toFixed(2)} ({f.confidence_kind})</p><p>{f.limitations}</p>
        {r.reference && <p><a className="text-cy" href={r.reference} target="_blank" rel="noreferrer">{f.cwe_id} reference at MITRE</a> · {r.secure_coding}</p>}</Section>
    </Page>
  )
}
