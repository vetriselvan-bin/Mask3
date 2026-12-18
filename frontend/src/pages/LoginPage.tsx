import { Navigate, useNavigate } from 'react-router-dom'
import { useSession } from '../hooks/session'
import LoginForm from '../components/auth/LoginForm'
import PageHeader from '../components/ui/PageHeader'
import { Spinner } from '../components/ui/Feedback'

/** Standalone sign-in page (also where Sign out lands). Already signed in -> straight to the dashboard. */
export default function LoginPage() {
  const { session } = useSession()
  const navigate = useNavigate()

  if (session.status === 'authenticated') return <Navigate to="/" replace />
  if (session.status === 'checking') return <Spinner label="Checking session…" />

  return (
    <div data-testid="page-login">
      <PageHeader title="Sign in" description="Use your MASKX username and password. Your role is decided by the server." />
      <section className="max-w-md rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <LoginForm onSignedIn={() => navigate('/', { replace: true })} />
      </section>
    </div>
  )
}
