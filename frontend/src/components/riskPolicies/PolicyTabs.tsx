import { NavLink } from 'react-router-dom'

const TABS = [
  { to: '/policies', label: 'Masking policies', end: true },
  { to: '/policies/risk', label: 'Risk policies', end: false },
]

/** Sub-navigation of the existing "Policy Management" area (the sidebar keeps a single entry). */
export default function PolicyTabs() {
  return (
    <nav aria-label="Policy management sections" className="-mt-2 mb-4 flex gap-1 border-b border-slate-200">
      {TABS.map((t) => (
        <NavLink
          key={t.to}
          to={t.to}
          end={t.end}
          className={({ isActive }) =>
            `-mb-px border-b-2 px-4 py-2 text-sm font-medium ${
              isActive ? 'border-brand-600 text-brand-700' : 'border-transparent text-slate-600 hover:text-slate-900'
            }`
          }
        >
          {t.label}
        </NavLink>
      ))}
    </nav>
  )
}
