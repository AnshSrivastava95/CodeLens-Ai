import { useRef, useState } from 'react'
import { FileUp, FolderUp, Loader2, ScanSearch } from 'lucide-react'
import CodeEditor from '../CodeEditor'
import { api, post, type ScanResult } from '../api'
import { ErrorBox, FindingRow, Page, pct, Warnings } from '../ui'
import { SAMPLE } from '../sample'

export default function Analyzer() {
  const [code, setCode] = useState(SAMPLE)
  const [language, setLanguage] = useState('auto')
  const [filename, setFilename] = useState<string>()
  const [ml, setMl] = useState(true)
  const [deep, setDeep] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ScanResult>()
  const [stale, setStale] = useState(false)
  const [project, setProject] = useState(false)
  const [line, setLine] = useState<{ n: number }>()
  const fileRef = useRef<HTMLInputElement>(null)
  const dirRef = useRef<HTMLInputElement>(null)

  const go = async (call: () => Promise<ScanResult>, isProject = false) => {
    setBusy(true); setError('')
    try { setResult(await call()); setStale(false); setProject(isProject) } catch (e) { setError((e as Error).message) }
    setBusy(false)
  }
  const analyze = () => go(() => post('/analyze', { code, language, filename, use_ml: ml, use_transformer: deep }))
  const open = async (f?: File) => {
    if (!f) return
    if (f.size > 300_000) return setError('The file is larger than 300,000 bytes.')
    setCode(await f.text()); setFilename(f.name); setLanguage('auto'); setResult(undefined)
  }
  const scanProject = (list: FileList | null) => {
    const files = [...(list ?? [])].filter((f) => /\.(c|h|cc|cpp|cxx|hpp|hh)$/i.test(f.name))
    if (!files.length) return setError('No C or C++ files were found in the selection.')
    if (files.length > 50) return setError('A project scan accepts at most 50 files.')
    const form = new FormData()
    files.forEach((f) => form.append('files', f, f.webkitRelativePath || f.name))
    form.append('name', files[0].webkitRelativePath.split('/')[0] || 'project')
    form.append('use_ml', String(ml)); form.append('use_transformer', String(deep))
    go(() => api('/analyze/project', { method: 'POST', body: form }), true)
  }
  return (
    <Page title="Code analyzer">
      <div className="flex flex-wrap items-center gap-3">
        <button className="btn btn-primary" onClick={analyze} disabled={busy || !code.trim()}>
          {busy ? <Loader2 size={16} className="animate-spin" /> : <ScanSearch size={16} />}{busy ? 'Analyzing' : 'Analyze'}</button>
        <select aria-label="Language" className="input" value={language} onChange={(e) => setLanguage(e.target.value)}>
          <option value="auto">Detect language</option><option value="c">C</option><option value="cpp">C++</option></select>
        <button className="btn" onClick={() => fileRef.current?.click()}><FileUp size={15} />Open file</button>
        <button className="btn" onClick={() => dirRef.current?.click()} disabled={busy}><FolderUp size={15} />Scan folder</button>
        <input ref={fileRef} aria-label="Source file" hidden type="file" accept=".c,.h,.cc,.cpp,.cxx,.hpp,.hh" onChange={(e) => { open(e.target.files?.[0]); e.target.value = '' }} />
        <input ref={dirRef} aria-label="Source folder" hidden type="file" multiple {...{ webkitdirectory: '' }} onChange={(e) => { scanProject(e.target.files); e.target.value = '' }} />
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="size-4 accent-vi" checked={ml} onChange={(e) => setMl(e.target.checked)} />ML model</label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="size-4 accent-vi" checked={deep} disabled={!ml} onChange={(e) => setDeep(e.target.checked)} />CodeBERT (experimental, slower)</label>
      </div>
      {error && <ErrorBox message={error} />}
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <div className={`relative h-[70vh] min-w-0 overflow-hidden rounded-2xl border border-[#aab8ff2b] shadow-[0_30px_90px_-40px_#6336e6] ${busy ? 'scanning' : ''}`}>
          <CodeEditor value={code} language={language} onChange={(v) => { if (v !== code) { setCode(v); setStale(true) } }}
            findings={result && !stale && !project ? result.findings : []} line={line} />
        </div>
        <section aria-label="Findings" className="panel max-h-[70vh] space-y-3 overflow-y-auto">
          {!result ? <p className="muted">Run an analysis to see findings here. Your code is parsed, never executed.</p> : <>
            <h2 className="text-2xl">{result.findings.length} potential {result.findings.length === 1 ? 'issue' : 'issues'}</h2>
            {stale && <p className="text-sm text-amber-200">The code has changed since this analysis.</p>}
            <p className="muted">{result.disclaimer}</p>
            <Warnings items={result.scan.warnings} />
            <ul>{result.findings.map((f) => <FindingRow key={f.finding_id} f={f} onSelect={project ? undefined : () => setLine({ n: f.start_line })} />)}</ul>
            {result.scan.functions.some((f) => f.ml) && <details className="text-sm"><summary className="cursor-pointer">ML score per function</summary>
              <ul className="mt-2 space-y-1">{result.scan.functions.map((f, i) => f.ml && <li key={i} className="flex justify-between gap-3">
                <span className="truncate font-mono">{f.name}</span><span>{pct(f.ml.probability)} {f.ml.flagged ? '(flagged)' : `(below ${pct(f.ml.threshold)})`}</span></li>)}</ul></details>}
          </>}
        </section>
      </div>
    </Page>
  )
}
