import { Link } from 'react-router-dom'
import { Card } from '@/components/ui'

export function HomePage() {
  return (
    <div className="space-y-6">
      <h1 className="text-3xl font-semibold text-slate-900">SecureLearn LMS</h1>
      <p className="text-slate-700">Course material, assessment and records for the whole university.</p>
      <div className="grid gap-4 md:grid-cols-2">
        <Card title="Course catalogue">
          <Link to="/catalogue" className="text-indigo-700 hover:underline">
            Browse courses
          </Link>
        </Card>
        <Card title="Announcements">
          <Link to="/announcements" className="text-indigo-700 hover:underline">
            University announcements
          </Link>
        </Card>
      </div>
    </div>
  )
}
