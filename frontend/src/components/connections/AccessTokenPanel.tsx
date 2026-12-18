import { KeyRound } from 'lucide-react'
import LoginForm from '../auth/LoginForm'

interface AccessTokenPanelProps {
  reason: string
  onSaved: () => void
}

/**
 * The sign-in prompt shown wherever the backend answered 401 (or no token exists). It is now a real username/password
 * form (POST /api/auth/login); the old "paste a token" input is gone. The backend decides who may do what.
 * (The component and test id keep their original names so every page keeps working unchanged.)
 */
export default function AccessTokenPanel({ reason, onSaved }: AccessTokenPanelProps) {
  return (
    <section className="max-w-md rounded-xl border border-amber-200 bg-amber-50 p-5" data-testid="access-token-panel">
      <div className="flex items-start gap-3">
        <KeyRound className="mt-0.5 h-5 w-5 text-amber-700" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold text-amber-900">Sign-in required</h3>
          <p className="mt-1 mb-3 text-sm text-amber-800">{reason}</p>
          <LoginForm onSignedIn={onSaved} tone="amber" />
        </div>
      </div>
    </section>
  )
}
