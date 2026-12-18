import {
  Database,
  FileClock,
  GitCompare,
  LayoutDashboard,
  ScanSearch,
  Settings2,
  ShieldAlert,
  TableProperties,
  Terminal,
  Trophy,
  type LucideIcon,
} from 'lucide-react'

export interface NavItem {
  path: string
  label: string
  description: string
  icon: LucideIcon
  /** Shown only when the backend has confirmed the Admin role (see hooks/adminAccess.ts). */
  adminOnly?: boolean
}

export const NAV_ITEMS: NavItem[] = [
  { path: '/', label: 'Dashboard', description: 'Overview of protection status', icon: LayoutDashboard },
  { path: '/connections', label: 'Database Connections', description: 'Target databases', icon: Database },
  { path: '/scanner', label: 'PII Scanner', description: 'Automated sensitive-data discovery', icon: ScanSearch },
  { path: '/sensitive-columns', label: 'Sensitive Columns', description: 'Tagged columns and levels (Admin)', icon: TableProperties, adminOnly: true },
  { path: '/sql-playground', label: 'SQL Playground', description: 'Run queries as a role', icon: Terminal },
  { path: '/masking-comparison', label: 'Masking Comparison', description: 'Compare role views side by side', icon: GitCompare },
  { path: '/risk-monitoring', label: 'Risk Monitoring', description: 'Zero-trust activity and alerts', icon: ShieldAlert },
  { path: '/leaderboard', label: 'Admin Leaderboard', description: 'User risk ranking (Admin)', icon: Trophy, adminOnly: true },
  { path: '/policies', label: 'Policy Management', description: 'Masking policy definitions (Admin)', icon: Settings2, adminOnly: true },
  { path: '/audit-logs', label: 'Audit Logs', description: 'Who ran which query (Admin)', icon: FileClock, adminOnly: true },
]
