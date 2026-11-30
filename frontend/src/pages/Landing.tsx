import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth'
import { ArrowRight, Loader2, ScanEye } from 'lucide-react'
import { post, type ScanResult } from '../api'
import { Badge, ErrorBox, Logo } from '../ui'
import { SAMPLE } from '../sample'
import XrayLens, { type Mark } from '../XrayLens'

// Output of a real scan of SAMPLE. "Scan it live" replaces it with a fresh result.
const RECORDED: Mark[] = [
  { line: 7, label: 'CWE-120' }, { line: 8, label: 'CWE-134' }, { line: 15, label: 'CWE-787' }, { line: 16, label: 'CWE-476' }, { line: 18, label: 'CWE-416' },
]
const FEATURES = [
  ['Reads structure, not just text', 'Syntax-tree rules look for memory errors, injection and format string bugs. Semgrep and Cppcheck join in when installed.'],
  ['Admits what it does not know', 'Models trained on PrimeVul publish their own error rates, including the unflattering ones.'],
  ['Shows its evidence', 'Each finding says what detected it, why, how confident it is, and where its knowledge ends.'],
  ['Suggests the safer version', 'CWE-specific fixes for you to review. Your code is never executed or changed.'],
]

export default function Landing() {
  const [result, setResult] = useState<ScanResult>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const { user } = useAuth()
  const nav = useNavigate()
  const run = async () => {
    if (!user) return nav('/login', { state: { from: '/' } })
    setBusy(true); setError('')
    try { setResult(await post<ScanResult>('/analyze', { code: SAMPLE, language: 'c', filename: 'demo.c' })) }
    catch (e) { setError((e as Error).message) }
    setBusy(false)
  }
  const marks = result ? result.findings.filter((f) => f.detection_source !== 'ml').map((f) => ({ line: f.start_line, label: f.cwe_id ?? 'Finding' })) : RECORDED
  return (
    <div className="page mx-auto max-w-[88rem] px-5 md:px-10">
      <header className="flex items-center justify-between py-6"><Logo /><Link className="btn" to={user ? '/dashboard' : '/login'}>{user ? 'Dashboard' : 'Log in'}</Link></header>
      <section className="grid items-center gap-12 pt-8 pb-20 lg:min-h-[78vh] lg:grid-cols-[1fr_1.1fr] lg:gap-16">
        <div>
          <h1 className="text-[clamp(3rem,6.6vw,6rem)] leading-[.95] font-extrabold tracking-[-.035em]">X-ray vision for <span className="text-cy">C and C++</span></h1>
          <p className="mt-7 max-w-[46ch] text-lg leading-relaxed text-[#a9b5da]">
            Static analysis and machine learning look through your code for potential vulnerabilities, then show you the evidence. Your code is parsed, never executed.
          </p>
          <div className="mt-9 flex flex-wrap gap-3">
            <Link className="btn btn-primary !px-6 !py-3 !text-base" to="/analyze">Get Started <ArrowRight size={18} /></Link>
            <button className="btn !px-6 !py-3 !text-base" onClick={run} disabled={busy}>
              {busy ? <Loader2 size={18} className="animate-spin" /> : <ScanEye size={18} />}{busy ? 'Scanning' : 'Scan it live'}</button>
          </div>
          <p className="muted mt-6">Supports C and C++. Python and Java are planned.</p>
        </div>
        <div className="min-w-0">
          <div className={busy ? 'scanning relative overflow-hidden rounded-[20px]' : ''}><XrayLens marks={marks} open={!!result} /></div>
          <div className="mt-4">{error ? <ErrorBox message={error} /> : result
            ? <ul className="flex flex-wrap gap-x-5 gap-y-2 text-sm">{result.findings.map((f) => <li key={f.finding_id} className="flex items-center gap-2"><Badge s={f.severity} />{f.title}</li>)}</ul>
            : <p className="muted">Move the lens over the code to reveal what a scan found.</p>}</div>
        </div>
      </section>
      <section className="grid gap-x-16 gap-y-12 border-t border-[#aab8ff1c] py-16 md:grid-cols-2">
        {FEATURES.map(([t, d]) => <div key={t}><h2 className="text-2xl">{t}</h2><p className="mt-2 max-w-[52ch] leading-relaxed text-[#a9b5da]">{d}</p></div>)}
      </section>
      <p className="muted border-t border-[#aab8ff1c] py-8">CodeLens X is a research prototype. No tool finds every vulnerability, and findings need review. <Link className="text-cy" to="/privacy">Privacy notice</Link></p>
    </div>
  )
}
