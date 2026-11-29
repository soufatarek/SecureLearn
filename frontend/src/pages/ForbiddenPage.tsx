import { Link } from 'react-router-dom'

export function ForbiddenPage() {
  return (
    <div className="mx-auto max-w-lg p-10 text-center">
      <h1 className="text-2xl font-semibold">You do not have access to this page</h1>
      <p className="mt-2 text-sm text-slate-600">If you think this is wrong, contact your department or the registry.</p>
      <Link to="/dashboard" className="mt-4 inline-block text-indigo-700 hover:underline">
        Back to your dashboard
      </Link>
    </div>
  )
}
