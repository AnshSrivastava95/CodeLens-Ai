import { useEffect, useRef } from 'react'
import * as monaco from 'monaco-editor'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'
import Editor, { loader } from '@monaco-editor/react'
import type { Finding } from './api'

// Bundle Monaco locally: the default loader would fetch it from a CDN.
self.MonacoEnvironment = { getWorker: () => new EditorWorker() }
loader.config({ monaco })
monaco.editor.defineTheme('xray', {
  base: 'vs-dark', inherit: true,
  rules: [{ token: 'keyword', foreground: 'a78bff' }, { token: 'string', foreground: '8ff0c8' }, { token: 'number', foreground: 'ffb37a' },
    { token: 'comment', foreground: '64719c', fontStyle: 'italic' }, { token: 'type', foreground: '5ef0ff' }, { token: 'delimiter', foreground: '93a3cf' }],
  colors: { 'editor.background': '#050815', 'editor.foreground': '#dfe5fb', 'editorLineNumber.foreground': '#465280', 'editorLineNumber.activeForeground': '#5ef0ff',
    'editor.lineHighlightBackground': '#0d1430', 'editor.lineHighlightBorder': '#00000000', 'editorCursor.foreground': '#5ef0ff', 'editor.selectionBackground': '#8f6bff55' },
})

interface Props { value: string; language: string; onChange: (v: string) => void; findings: Finding[]; line?: { n: number } }

export default function CodeEditor({ value, language, onChange, findings, line }: Props) {
  const editor = useRef<monaco.editor.IStandaloneCodeEditor | null>(null)
  const marks = useRef<monaco.editor.IEditorDecorationsCollection | null>(null)
  const paint = () => {
    marks.current?.set(findings.map((f) => ({
      range: new monaco.Range(f.start_line, 1, f.end_line, 1),
      options: { isWholeLine: true, className: f.detection_source === 'ml' ? 'ml-line' : 'vuln-line', hoverMessage: { value: f.title } },
    })))
  }
  useEffect(paint, [findings])
  useEffect(() => { if (line) editor.current?.revealLineInCenter(line.n) }, [line])
  return <Editor height="100%" theme="xray" language={language === 'c' ? 'c' : 'cpp'} value={value} onChange={(v) => onChange(v ?? '')}
    onMount={(e) => { editor.current = e; marks.current = e.createDecorationsCollection(); paint(); document.fonts?.ready.then(() => monaco.editor.remeasureFonts()) }}
    options={{ minimap: { enabled: false }, fontSize: 14, fontLigatures: false, lineHeight: 24, fontFamily: '"JetBrains Mono Variable", Consolas, monospace', padding: { top: 16 }, scrollBeyondLastLine: false, automaticLayout: true }} />
}
