import { useEffect, useRef } from 'react'
import { SAMPLE } from './sample'

export interface Mark { line: number; label: string }
const LINES = SAMPLE.trimEnd().split('\n')

/** Two aligned copies of the code; the X-ray copy is visible only inside the lens. */
export default function XrayLens({ marks, open }: { marks: Mark[]; open: boolean }) {
  const box = useRef<HTMLDivElement>(null)
  const held = useRef(false)
  const move = (x: number, y: number) => {
    box.current?.style.setProperty('--x', `${x}px`)
    box.current?.style.setProperty('--y', `${y}px`)
  }
  useEffect(() => {
    if (open || !window.matchMedia || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    let id = 0
    const drift = (t: number) => {
      const el = box.current
      if (el && !held.current) move(Math.min(el.clientWidth * 0.5, 250) * (1 + 0.3 * Math.sin(t / 1900)), el.clientHeight * (0.56 - 0.26 * Math.cos(t / 2700)))
      id = requestAnimationFrame(drift)
    }
    id = requestAnimationFrame(drift)
    return () => cancelAnimationFrame(id)
  }, [open])
  const labels = new Map<number, string>()
  marks.forEach((m) => labels.set(m.line, m.label))
  const rows = (xray: boolean) => LINES.map((l, i) => (
    <div key={i} className={`row ${xray && labels.has(i + 1) ? 'hot' : ''}`}>
      <span className="ln">{i + 1}</span><span>{l || ' '}</span>{xray && labels.has(i + 1) && <span className="tag">{labels.get(i + 1)}</span>}
    </div>
  ))
  return (
    <div ref={box} className={`lens ${open ? 'open' : ''}`} onPointerLeave={() => { held.current = false }}
      onPointerMove={(e) => { if (open) return; held.current = true; const r = e.currentTarget.getBoundingClientRect(); move(e.clientX - r.left, e.clientY - r.top) }}>
      <pre className="plain">{rows(false)}</pre>
      <pre className="xray" aria-hidden="true">{rows(true)}</pre>
      <div className="ring" />
    </div>
  )
}
