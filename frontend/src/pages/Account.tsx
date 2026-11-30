import { useState, type FormEvent, type InputHTMLAttributes, type ReactNode } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { post } from '../api'
import { useAuth, type User } from '../auth'
import { ErrorBox, Logo, Page, when } from '../ui'

const Field = ({ label, hint, ...p }: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement>) => (
  <label className="block text-sm"><span className="mb-1.5 block text-[#dfe5fb]">{label}</span>
    <input className="input w-full !py-3 !text-base" required {...p} />{hint && <span className="muted mt-1 block">{hint}</span>}</label>
)

function useForm(send: (f: Record<string, string>) => Promise<void>) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = e.currentTarget
    setBusy(true); setError('')
    try { await send(Object.fromEntries(new FormData(form)) as Record<string, string>); form.reset() } catch (x) { setError((x as Error).message) }
    setBusy(false)
  }
  return { busy, error, submit }
}

const Shell = ({ children }: { children: ReactNode }) => (
  <div className="page mx-auto flex min-h-screen max-w-md flex-col px-5 py-6"><Logo /><div className="my-auto py-10">{children}</div></div>
)

export function SignIn({ signup = false }: { signup?: boolean }) {
  const { user, setUser } = useAuth()
  const from = (useLocation().state as { from?: string } | null)?.from
  const target = from?.startsWith('/') && !from.startsWith('//') ? from : '/dashboard'
  const { busy, error, submit } = useForm(async (f) => setUser(await post<User>(signup ? '/auth/signup' : '/auth/login', f)))
  if (user) return <Navigate to={target} replace />
  return (
    <Shell>
      <h1 className="text-4xl">{signup ? 'Create your account' : 'Welcome back'}</h1>
      <p className="muted mt-2">{signup ? 'Your scans and reports are visible only to your account.' : 'Log in to see your scans and reports.'}</p>
      <form onSubmit={submit} className="panel mt-7 space-y-5 md:!p-7">
        {error && <ErrorBox message={error} />}
        {signup && <Field label="Name" name="name" autoComplete="name" maxLength={80} />}
        <Field label="Email" name="email" type="email" autoComplete="email" maxLength={254} />
        <Field label="Password" name="password" type="password" autoComplete={signup ? 'new-password' : 'current-password'} minLength={signup ? 10 : undefined} maxLength={128}
          hint={signup ? 'At least 10 characters.' : undefined} />
        <button className="btn btn-primary w-full justify-center !py-3 !text-base" disabled={busy}>{busy && <Loader2 size={17} className="animate-spin" />}{signup ? 'Create account' : 'Log in'}</button>
        {signup && <p className="muted">By signing up you accept the <Link className="text-cy" to="/privacy">privacy notice</Link>.</p>}
      </form>
      <p className="mt-5 text-sm">{signup ? 'Already have an account? ' : 'New here? '}
        <Link className="text-cy" to={signup ? '/login' : '/signup'} state={{ from }}>{signup ? 'Log in' : 'Create an account'}</Link></p>
    </Shell>
  )
}

export function Account() {
  const { user, setUser } = useAuth()
  const nav = useNavigate()
  const [saved, setSaved] = useState(false)
  const change = useForm(async (f) => { setSaved(false); await post('/auth/password', f); setSaved(true) })
  const remove = useForm(async (f) => { await post('/auth/delete', f); setUser(null); nav('/') })
  if (!user) return null
  return (
    <Page title="Account">
      <section className="panel"><h2 className="text-xl">{user.name}</h2><p className="muted mt-1">{user.email}, member since {when(user.created_at)}{user.is_admin && ', administrator'}</p></section>
      <div className="grid items-start gap-5 lg:grid-cols-2">
        <form onSubmit={change.submit} className="panel space-y-4"><h2 className="text-lg">Change password</h2>
          {change.error && <ErrorBox message={change.error} />}{saved && <p role="status" className="text-sm text-cy">Password changed. Other devices were logged out.</p>}
          <Field label="Current password" name="current" type="password" autoComplete="current-password" maxLength={128} />
          <Field label="New password" name="new" type="password" autoComplete="new-password" minLength={10} maxLength={128} hint="At least 10 characters." />
          <button className="btn btn-primary" disabled={change.busy}>Change password</button></form>
        <form onSubmit={remove.submit} className="panel space-y-4"><h2 className="text-lg">Delete account</h2>
          {remove.error && <ErrorBox message={remove.error} />}
          <p className="text-sm">This permanently deletes your account, scans, findings and reports.</p>
          <Field label="Confirm with your password" name="password" type="password" autoComplete="current-password" maxLength={128} />
          <button className="btn !border-[#ff5c7a88] !text-[#ffc2cd]" disabled={remove.busy}>Delete my account</button></form>
      </div>
    </Page>
  )
}

export const Privacy = () => (
  <div className="page mx-auto max-w-2xl space-y-5 px-5 py-6 leading-relaxed"><Logo />
    <h1 className="pt-8 text-4xl">Privacy notice</h1>
    <h2 className="text-xl">What is stored</h2>
    <p>Your name, email, a one-way hash of your password, your scan history, and the code snippets and function names in your findings. Whole source files are not kept, but a snippet can contain a large part of a short file. Do not scan code you may not share with this site's operator.</p>
    <h2 className="text-xl">Who can see it</h2>
    <p>Other users cannot see your data. The operator of this site and its hosting and database providers can technically access it.</p>
    <h2 className="text-xl">Cookies</h2><p>One essential cookie keeps you logged in for up to 14 days. There is no advertising or tracking.</p>
    <h2 className="text-xl">Deleting your data</h2><p>Delete your account on the Account page. Its data is removed from the live database immediately; provider backups expire later. Hashed rate-limit records, which do not contain your email or address in readable form, are kept for about two days.</p>
    <Link className="text-cy" to="/">Back to the home page</Link>
  </div>
)
