import { useState } from 'react'
import { Outlet } from 'react-router-dom'
import AdminAccessProvider from './AdminAccessProvider'
import Header from './Header'
import SessionProvider from './SessionProvider'
import Sidebar from './Sidebar'

export default function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false)

  return (
    <SessionProvider>
    <AdminAccessProvider>
      <div className="flex h-full">
        <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
        <div className="flex min-w-0 flex-1 flex-col">
          <Header onMenuClick={() => setSidebarOpen(true)} />
          <main className="flex-1 overflow-y-auto p-4 sm:p-6">
            <Outlet />
          </main>
        </div>
      </div>
    </AdminAccessProvider>
    </SessionProvider>
  )
}
