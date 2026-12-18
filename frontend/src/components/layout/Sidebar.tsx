import { NavLink } from 'react-router-dom'
import { Shield, X } from 'lucide-react'
import { NAV_ITEMS } from '../../config/navigation'
import { useAdminAccess } from '../../hooks/adminAccess'

interface SidebarProps {
  open: boolean
  onClose: () => void
}

export default function Sidebar({ open, onClose }: SidebarProps) {
  const { state } = useAdminAccess()
  // Fail closed: admin-only entries appear only after the backend has confirmed the Admin role.
  const items = NAV_ITEMS.filter((item) => !item.adminOnly || state === 'admin')
  return (
    <>
      {/* mobile backdrop */}
      <div
        className={`fixed inset-0 z-30 bg-slate-900/50 transition-opacity lg:hidden ${
          open ? 'opacity-100' : 'pointer-events-none opacity-0'
        }`}
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        id="sidebar"
        data-testid="sidebar"
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col bg-brand-900 text-brand-100 transition-transform duration-200 lg:static lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 shrink-0 items-center justify-between px-5">
          <div className="flex items-center gap-2">
            <Shield className="h-6 w-6 text-brand-500" aria-hidden="true" />
            <span className="text-lg font-bold tracking-wide text-white">MASKX</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-brand-100 hover:bg-white/10 lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 pb-4" aria-label="Main navigation">
          {items.map(({ path, label, icon: Icon }) => (
            <NavLink
              key={path}
              to={path}
              end={path === '/'}
              onClick={onClose}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  isActive ? 'bg-brand-600 text-white' : 'text-brand-100 hover:bg-white/10'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-white/10 px-5 py-3 text-xs text-brand-100/70">
          Smart Data Masking for PII Protection
        </div>
      </aside>
    </>
  )
}
