import { Link } from 'react-router-dom'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ScanSearch } from 'lucide-react'
import { useApi, type Scan, type Severity } from '../api'
import { ErrorBox, Loading, Page, SEV, when } from '../ui'

interface Summary {
  total_scans: number; total_findings: number; severity: Record<string, number>; cwe: Record<string, number>
  score: number | null; score_formula: string; recent: Scan[]
}
const ARC = 2 * Math.PI * 84

function ScoreLens({ score }: { score: number | null }) {
  return (
    <div className="relative mx-auto size-60 shrink-0">
      <svg viewBox="0 0 200 200" className="size-full -rotate-90 overflow-visible" aria-hidden="true">
        <defs><linearGradient id="arc"><stop stopColor="#8f6bff" /><stop offset="1" stopColor="#5ef0ff" /></linearGradient></defs>
        <circle cx="100" cy="100" r="84" fill="none" stroke="#aab8ff1c" strokeWidth="13" />
        {score != null && score > 0 && <circle cx="100" cy="100" r="84" fill="none" stroke="url(#arc)" strokeWidth="13" strokeLinecap="round"
          strokeDasharray={`${(ARC * score) / 100} ${ARC}`} style={{ filter: 'drop-shadow(0 0 9px #8f6bffcc)' }} />}
      </svg>
      <div className="absolute inset-0 grid place-content-center text-center">
        <p className="font-display text-6xl font-bold text-white tabular-nums">{score ?? 'n/a'}</p><p className="muted">Security score</p>
      </div>
    </div>
  )
}

const Big = ({ value, label, color }: { value: number; label: string; color?: string }) => (
  <div><p className="font-display text-5xl font-bold text-white tabular-nums" style={color && value ? { color, textShadow: `0 0 28px ${color}77` } : undefined}>{value}</p><p className="muted mt-1">{label}</p></div>
)

export default function Dashboard() {
  const { data, error } = useApi<Summary>('/analytics/summary')
  const models = useApi<{ available: Record<string, unknown>; analyzers: Record<string, boolean> }>('/models/status')
  if (error) return <Page title="Dashboard"><ErrorBox message={error} /></Page>
  if (!data) return <Page title="Dashboard"><Loading /></Page>
  const sev = (Object.keys(SEV) as Severity[]).map((name) => ({ name, n: data.severity[name] ?? 0 }))
  const cwe = Object.entries(data.cwe).map(([name, n]) => ({ name, n })).sort((a, b) => b.n - a.n).slice(0, 8)
  const parts = Object.entries({ ...models.data?.available, ...models.data?.analyzers }).filter(([, v]) => typeof v === 'boolean')
  return (
    <Page title="Dashboard" actions={<Link className="btn btn-primary" to="/analyze"><ScanSearch size={16} />New scan</Link>}>
      <section className="panel flex flex-wrap items-center gap-x-14 gap-y-8 md:!p-8">
        <ScoreLens score={data.score} />
        <div className="min-w-0 flex-1 basis-72 space-y-8">
          <div className="grid grid-cols-2 gap-6 lg:grid-cols-4">
            <Big value={data.total_scans} label="Total scans" /><Big value={data.total_findings} label="Potential vulnerabilities" />
            <Big value={data.severity.critical ?? 0} label="Critical" color={SEV.critical} /><Big value={data.severity.high ?? 0} label="High risk" color={SEV.high} />
          </div>
          <div>
            <div className="flex h-3 gap-1 overflow-hidden rounded-full bg-[#aab8ff14]" aria-hidden="true">
              {sev.filter((s) => s.n).map((s) => <div key={s.name} className="rounded-full" style={{ flex: s.n, background: SEV[s.name], boxShadow: `0 0 16px ${SEV[s.name]}` }} />)}</div>
            <ul aria-label="Severity distribution" className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm">{sev.map((s) => <li key={s.name} className="flex items-center gap-2 capitalize">
              <span className="size-2.5 rounded-full" style={{ background: SEV[s.name] }} />{s.name}: {s.n}</li>)}</ul>
          </div>
          <details className="muted"><summary className="cursor-pointer">How the score works</summary><p className="mt-2 max-w-prose">{data.score_formula}</p></details>
        </div>
      </section>
      <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
        <section className="panel"><h2 className="mb-5 text-lg">Most frequent weaknesses</h2>
          {cwe.length === 0 ? <p className="muted">No findings yet. Run a scan to see the distribution.</p> :
            <ResponsiveContainer width="100%" height={Math.max(90, cwe.length * 36)}>
              <BarChart data={cwe} layout="vertical" margin={{ left: 0, right: 36, top: 0, bottom: 0 }}>
                <defs><linearGradient id="bar"><stop stopColor="#8f6bff" /><stop offset="1" stopColor="#5ef0ff" /></linearGradient></defs>
                <XAxis type="number" hide allowDecimals={false} /><YAxis type="category" dataKey="name" width={100} axisLine={false} tickLine={false} tick={{ fill: '#dfe5fb', fontSize: 13 }} />
                <Tooltip cursor={{ fill: '#8f6bff14' }} contentStyle={{ background: '#0c1430', border: '1px solid #aab8ff33', borderRadius: 10 }} />
                <Bar dataKey="n" name="findings" fill="url(#bar)" radius={6} barSize={11} label={{ position: 'right', fill: '#c3cce6', fontSize: 13 }} />
              </BarChart></ResponsiveContainer>}
        </section>
        <section className="panel"><h2 className="mb-3 text-lg">Component status</h2>
          {models.error ? <ErrorBox message={models.error} /> : <ul className="text-sm">{parts.map(([k, v]) => (
            <li key={k} className="flex items-center justify-between border-b border-[#aab8ff12] py-2.5 last:border-0"><span className="capitalize">{k.replaceAll('_', ' ')}</span>
              <span className={`flex items-center gap-2 ${v ? 'text-cy' : 'text-[#7683b0]'}`}><span className="pulse" />{v ? 'available' : 'not available'}</span></li>))}</ul>}
        </section>
      </div>
      <section className="panel"><h2 className="mb-2 text-lg">Recent scans</h2>
        {data.recent.length === 0 ? <p className="muted">No scans yet.</p> :
          <ul>{data.recent.map((s) => <li key={s.id} className="flex flex-wrap items-center justify-between gap-x-4 border-b border-[#aab8ff12] py-3 text-sm last:border-0">
            <Link className="min-w-0 truncate font-mono text-[#f3f5ff] hover:text-cy" to={`/findings?scan_id=${s.id}`}>{s.name}</Link>
            <span className="muted">{s.finding_count} findings, score {s.score}, {when(s.created_at)}</span></li>)}</ul>}
      </section>
    </Page>
  )
}
