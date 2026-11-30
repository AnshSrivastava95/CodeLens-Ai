import { useEffect, useState } from 'react'

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export interface Evidence {
  type: 'static' | 'ml'; tool: string; detail: string; probability?: number; threshold?: number
  function?: string; tokens?: { feature: string; contribution: number; lines: number[] }[]; explanation_model?: string
}
export interface Finding {
  finding_id: string; scan_id: string; rule_id: string; severity: Severity; confidence: number; confidence_kind: string
  cwe_id: string | null; cwe_name: string; title: string; description: string; file_path: string; language: string
  start_line: number; end_line: number; snippet_start: number; code_snippet: string
  detection_source: 'static' | 'ml' | 'combined'; evidence: Evidence[]; limitations: string
  remediation: {
    why_unsafe: string; attack_scenario: string; example_unsafe: string; safer_alternative: string
    explanation: string; limitations: string; notice: string; reference: string | null; secure_coding: string
  }
}
export interface Scan {
  id: string; name: string; language: string; files: number; lines: number; duration_ms: number; score: number
  warnings: string[]; created_at: string; report_id: string; finding_count: number
  functions: { name: string; start_line: number; ml: { model: string; probability: number; threshold: number; flagged: boolean } | null }[]
}
export interface ScanResult { scan: Scan; report_id: string; findings: Finding[]; disclaimer: string }

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) { super(message); this.status = status }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let r: Response
  try {
    r = await fetch(`/api${path}`, { ...init, credentials: 'same-origin', headers: { ...(init?.headers as Record<string, string>), 'X-CodeLens': '1' } })
  } catch {
    throw new Error('Cannot reach the backend. Please try again in a moment.')
  }
  const body = await r.json().catch(() => null)
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith('/auth/')) window.dispatchEvent(new Event('codelens:logout'))
    const d = body?.detail
    throw new ApiError(typeof d === 'string' ? d : Array.isArray(d) ? d.map((x) => x.msg).join('; ')
      : r.status >= 500 ? 'The backend is not responding. Please try again in a moment.' : `Request failed (${r.status}).`, r.status)
  }
  return body as T
}

export const post = <T,>(path: string, data: unknown) =>
  api<T>(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) })

export function useApi<T>(path: string, refresh = 0) {
  const [state, set] = useState<{ data?: T; error?: string; path: string }>({ path })
  useEffect(() => {
    let live = true
    api<T>(path).then((data) => live && set({ data, path }), (e) => live && set({ error: e.message, path }))
    return () => { live = false }
  }, [path, refresh])
  return state.path === path ? state : { path }
}
