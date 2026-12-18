import { Link } from 'react-router-dom'

export default function NotFoundPage() {
  return (
    <div data-testid="page-not-found" className="py-16 text-center">
      <h2 className="text-2xl font-bold text-slate-900">Page not found</h2>
      <p className="mt-2 text-sm text-slate-600">The page you requested does not exist.</p>
      <Link to="/" className="mt-4 inline-block text-sm font-medium text-brand-600 hover:underline">
        Back to dashboard
      </Link>
    </div>
  )
}
