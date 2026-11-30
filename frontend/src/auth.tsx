import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { api, ApiError } from './api'
import { ErrorBox, Loading, Page } from './ui'

export interface User { id: string; email: string; name: string; is_admin: boolean; created_at: string }
interface State { user: User | null; loading: boolean; error: string; setUser: (u: User | null) => void }
const Ctx = createContext<State>({ user: null, loading: true, error: '', setUser: () => {} })
export const useAuth = () => useContext(Ctx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    api<User>('/auth/me').then((u) => live && setUser(u), (e) => { if (live && !(e instanceof ApiError && e.status === 401)) setError(e.message) })
      .finally(() => live && setLoading(false))
    const out = () => setUser(null)
    window.addEventListener('codelens:logout', out)
    return () => { live = false; window.removeEventListener('codelens:logout', out) }
  }, [])
  return <Ctx.Provider value={{ user, loading, error, setUser: (u) => { setError(''); setUser(u) } }}>{children}</Ctx.Provider>
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading, error } = useAuth()
  const here = useLocation()
  if (loading) return <Page title=""><Loading /></Page>
  if (user) return children
  if (error) return <Page title="CodeLens X"><ErrorBox message={error} /></Page>
  return <Navigate to="/login" replace state={{ from: here.pathname + here.search }} />
}
