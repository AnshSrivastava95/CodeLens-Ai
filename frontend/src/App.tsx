import { lazy, Suspense } from 'react'
import { NavLink, Outlet, Route, Routes, Link } from 'react-router-dom'
import { BarChart3, Bug, Database, FileText, LayoutDashboard, ScanSearch } from 'lucide-react'
import { Loading, Logo, Page } from './ui'
import { useEffect, useState } from 'react'
import { LogOut, UserRound } from 'lucide-react'
import { api, post } from './api'
import { RequireAuth, useAuth } from './auth'
import { Account, Privacy, SignIn } from './pages/Account'
import Landing from './pages/Landing'
import Dashboard from './pages/Dashboard'
import { FindingDetail, Findings } from './pages/Findings'
import { Datasets, Models, Reports } from './pages/Data'

const Analyzer = lazy(() => import('./pages/Analyzer'))
const NAV = [['/dashboard', 'Dashboard', LayoutDashboard], ['/analyze', 'Analyzer', ScanSearch], ['/findings', 'Findings', Bug],
  ['/models', 'Models', BarChart3], ['/datasets', 'Datasets', Database], ['/reports', 'Reports', FileText]] as const

function BackendStatus() {
  const [up, setUp] = useState<boolean>()
  useEffect(() => {
    const check = () => { api('/health').then(() => setUp(true), () => setUp(false)) }
    check()
    const id = setInterval(check, 15000)
    return () => clearInterval(id)
  }, [])
  const [color, label] = up === undefined ? ['#93a3cf', 'Connecting'] : up ? ['#5ef0ff', 'Backend online'] : ['#ff5c7a', 'Backend offline']
  return <p className="flex items-center gap-2.5 px-3 py-2 text-sm" style={{ color }}><span className="pulse" />{label}</p>
}

function UserMenu() {
  const { user, setUser } = useAuth()
  const [failed, setFailed] = useState(false)
  const logout = async () => { try { await post('/auth/logout', {}); setUser(null) } catch { setFailed(true) } }
  return (
    <div className="flex items-center gap-1 md:border-t md:border-[#aab8ff1c] md:pt-2">
      <NavLink to="/account" className="nav-item min-w-0 flex-1"><UserRound size={16} className="shrink-0" /><span className="truncate">{user?.name}</span></NavLink>
      <button className="nav-item cursor-pointer" aria-label="Log out" title="Log out" onClick={logout}><LogOut size={16} /></button>
      {failed && <span role="alert" className="text-xs text-[#ff9db0]">Log out failed. Try again.</span>}
    </div>
  )
}

function Shell() {
  return (
    <div className="min-h-screen md:flex">
      <nav aria-label="Main" className="flex shrink-0 flex-wrap gap-1 items-center border-[#aab8ff1c] bg-[#070c1ecc] p-3 max-md:border-b md:sticky md:top-0 md:h-screen md:w-60 md:flex-col md:items-stretch md:border-r md:p-4">
        <div className="px-2 py-2 md:mb-5"><Logo /></div>
        {NAV.map(([to, label, Icon]) => (
          <NavLink key={to} to={to} className="nav-item">
            <Icon size={16} />{label}
          </NavLink>
        ))}
        <div className="md:mt-auto"><BackendStatus /></div>
        <UserMenu />
      </nav>
      <main className="min-w-0 flex-1"><Suspense fallback={<Page title=""><Loading /></Page>}><Outlet /></Suspense></main>
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<SignIn />} />
      <Route path="/signup" element={<SignIn signup />} />
      <Route path="/privacy" element={<Privacy />} />
      <Route element={<RequireAuth><Shell /></RequireAuth>}>
        <Route path="/account" element={<Account />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/analyze" element={<Analyzer />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/findings/:id" element={<FindingDetail />} />
        <Route path="/models" element={<Models />} />
        <Route path="/datasets" element={<Datasets />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="*" element={<Page title="Page not found"><Link className="text-cy" to="/dashboard">Go to the dashboard</Link></Page>} />
      </Route>
    </Routes>
  )
}
