import { useState } from 'react'
import { post, useApi, type Scan } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, num, Page, pct, when } from '../ui'

/* eslint-disable @typescript-eslint/no-explicit-any */
interface Status { training?: boolean; available: Record<string, any>; metrics: Record<string, any>; runs: any[] }
const COLS: [string, (t: any) => string][] = [
  ['Precision', (t) => pct(t.precision)], ['Recall', (t) => pct(t.recall)], ['F1', (t) => num(t.f1)], ['Macro F1', (t) => num(t.macro_f1)],
  ['ROC-AUC', (t) => num(t.roc_auc)], ['PR-AUC', (t) => `${num(t.pr_auc)} (chance ${num(t.pr_auc_random)})`],
  ['False positive rate', (t) => pct(t.false_positive_rate)], ['False negative rate', (t) => pct(t.false_negative_rate)],
  ['Accuracy', (t) => `${pct(t.accuracy)} (always "safe": ${pct(t.always_negative_accuracy)})`],
  ['Vulnerable vs patched', (t) => (t.paired_test ? `${pct(t.paired_test.ranking_accuracy)} (chance 50%)` : 'n/a')],
]

export function Models() {
  const [n, setN] = useState(0)
  const [msg, setMsg] = useState('')
  const { user } = useAuth()
  const { data, error } = useApi<Status>('/models/status', n)
  if (error) return <Page title="Model analytics"><ErrorBox message={error} /></Page>
  if (!data) return <Page title="Model analytics"><Loading /></Page>
  const det = Object.entries(data.metrics).filter(([, m]) => m.test)
  const cwe = data.metrics.cwe_classifier
  const job = async (target: string, kind: string) => {
    try { await post(`/models/${kind}`, { target }); setMsg(`Started: ${kind} ${target}. Refresh to see its status.`) } catch (e) { setMsg((e as Error).message) }
    setN(n + 1)
  }
  return (
    <Page title="Model analytics" actions={<button className="btn" onClick={() => setN(n + 1)}>Refresh</button>}>
      {msg && <p role="status" className="panel text-sm">{msg}</p>}
      {det.length === 0 ? <p>No model has been trained and evaluated yet.</p> : <>
        <p className="max-w-prose">Results on the held-out PrimeVul test split, at its natural class balance. These models are research prototypes. Use their output to prioritize review, not as proof.</p>
        <section className="panel overflow-x-auto"><table className="data"><thead><tr><th>Metric</th>{det.map(([k]) => <th key={k}>{k}</th>)}</tr></thead>
          <tbody>{COLS.map(([c, get]) => <tr key={c}><td>{c}</td>{det.map(([k, m]) => <td key={k}>{get(m.test)}</td>)}</tr>)}
            <tr><td>Last trained</td>{det.map(([k, m]) => <td key={k}>{when(m.trained_at)}</td>)}</tr>
            <tr><td>Dataset</td>{det.map(([k, m]) => <td key={k}>{m.dataset}</td>)}</tr>
            <tr><td>Training functions</td>{det.map(([k, m]) => <td key={k}>{m.train.n}</td>)}</tr></tbody></table></section>
        {det.some(([, m]) => (m.test.paired_test?.ranking_accuracy ?? 1) < 0.6) && <p className="max-w-prose text-sm text-amber-200">
          "Vulnerable vs patched" asks whether a model scores a vulnerable function above its own fix. A value near or below 50% means it has not learned what makes the code vulnerable, only what vulnerability-prone code tends to look like.</p>}
        <div className="grid gap-4 xl:grid-cols-2 2xl:grid-cols-3">{det.map(([k, m]) => { const c = m.test.confusion_matrix; return (
          <section key={k} className="panel min-w-0 overflow-x-auto"><h2 className="mb-2">{k}: confusion matrix</h2><table className="data"><thead><tr><th>Actual</th><th>Predicted safe</th><th>Predicted vulnerable</th></tr></thead>
            <tbody><tr><td>Safe</td><td>{c.tn}</td><td>{c.fp}</td></tr><tr><td>Vulnerable</td><td>{c.fn}</td><td>{c.tp}</td></tr></tbody></table></section>) })}</div>
      </>}
      {cwe && <section className="panel space-y-1"><h2>CWE classifier</h2>
        <p>Macro F1 {num(cwe.macro_f1)}, accuracy {pct(cwe.accuracy)} (most common class alone: {pct(cwe.majority_class_accuracy)}), {cwe.classes.length} classes, {cwe.n_test} test functions.</p>
        <p className="muted">{cwe.abstention.coverage === 0 ? 'It did not reach the required validation precision, so its predictions are withheld from findings.'
          : `Predictions are shown for the most confident ${pct(cwe.abstention.coverage)} only, where accuracy is ${pct(cwe.abstention.accuracy_when_shown)}.`}</p></section>}
      {user?.is_admin && data.training !== false && <section className="panel space-y-3"><h2>Train and evaluate</h2>
        {['baseline', 'cwe', 'transformer'].map((t) => <div key={t} className="flex flex-wrap items-center gap-3"><span className="w-28">{t}</span>
          <button className="btn" onClick={() => job(t, 'train')}>Train</button><button className="btn" onClick={() => job(t, 'evaluate')}>Evaluate</button></div>)}
        {data.runs.length > 0 && <table className="data"><thead><tr><th>Run</th><th>Type</th><th>Status</th><th>Recorded</th></tr></thead><tbody>{data.runs.map((r) =>
          <tr key={r.id}><td>{r.target}</td><td>{r.kind}</td><td>{r.status}</td><td>{when(r.started_at)}</td></tr>)}</tbody></table>}</section>}
    </Page>
  )
}

export function Datasets() {
  const { data, error } = useApi<{ datasets: any[] }>('/datasets/status')
  if (error) return <Page title="Datasets"><ErrorBox message={error} /></Page>
  if (!data) return <Page title="Datasets"><Loading /></Page>
  return (
    <Page title="Datasets">
      {data.datasets.length === 0 && <p>No dataset has been processed. See docs/DATASET_GUIDE.md.</p>}
      {data.datasets.map((d) => <section key={d.name} className="panel space-y-3">
        <div className="flex flex-wrap items-center gap-3"><h2 className="text-lg">{d.name} {d.version}</h2>
          <span className={`rounded border px-1.5 text-xs ${d.synthetic ? 'border-amber-400/50 text-amber-200' : 'border-cyan-400/50 text-cyan-200'}`}>{d.synthetic ? 'Synthetic' : 'Real-world'}</span>
          <span className="muted">{d.status}</span></div>
        <p className="muted">License: {d.license} · Source: {d.origin}</p>{d.note && <p className="text-sm">{d.note}</p>}
        <div className="overflow-x-auto"><table className="data"><thead><tr><th>Split</th><th>Records</th><th>Vulnerable</th><th>Share</th></tr></thead><tbody>
          {Object.entries<any>(d.splits).map(([k, s]) => <tr key={k}><td>{k}</td><td>{s.records.toLocaleString()}</td><td>{s.vulnerable.toLocaleString()}</td><td>{pct(s.vulnerable / s.records)}</td></tr>)}</tbody></table></div>
        {d.leakage && <p className="text-sm">Leakage check: {Object.values<number>(d.leakage).every((v) => v === 0) ? 'no exact-duplicate or commit overlap between splits' : 'overlap found'}.</p>}
      </section>)}
    </Page>
  )
}

export function Reports() {
  const { data, error } = useApi<Scan[]>('/reports')
  return (
    <Page title="Reports">
      {error ? <ErrorBox message={error} /> : !data ? <Loading /> : data.length === 0 ? <p>No reports yet. Each scan creates one.</p> :
        <section className="panel overflow-x-auto"><table className="data"><thead><tr><th>Scan</th><th>Date</th><th>Files</th><th>Findings</th><th>Score</th><th>Export</th></tr></thead>
          <tbody>{data.map((s) => <tr key={s.id}><td><a className="text-cy" href={`/findings?scan_id=${s.id}`}>{s.name}</a></td><td>{when(s.created_at)}</td><td>{s.files}</td><td>{s.finding_count}</td><td>{s.score}</td>
            <td className="space-x-3">{['json', 'csv', 'pdf'].map((x) => <a key={x} className="text-cy uppercase" href={`/api/reports/${s.report_id}?format=${x}&download=true`}>{x}</a>)}</td></tr>)}</tbody></table></section>}
    </Page>
  )
}
