import { useEffect, useState } from 'react'
import { getDashboardOverview, getRecentScans, getCriticalVulnerabilities, getAgentHealth } from '../services/api'
import { BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts'
import { AlertCircle, Activity, Users, Shield } from 'lucide-react'

const RISK_COLORS = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#6b7280',
}

const Dashboard = () => {
  const [overview, setOverview] = useState(null)
  const [recentScans, setRecentScans] = useState([])
  const [criticalVulns, setCriticalVulns] = useState([])
  const [agentHealth, setAgentHealth] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetchDashboardData()
  }, [])

  const fetchDashboardData = async () => {
    try {
      setLoading(true)
      const [overviewData, scansData, vulnsData, healthData] = await Promise.all([
        getDashboardOverview(),
        getRecentScans(5),
        getCriticalVulnerabilities(10),
        getAgentHealth()
      ])

      setOverview(overviewData)
      setRecentScans(scansData)
      setCriticalVulns(vulnsData)
      setAgentHealth(healthData)
    } catch (error) {
      console.error('Error fetching dashboard data:', error)
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    )
  }

  if (!overview) {
    return (
      <div className="text-center py-12">
        <p className="text-gray-500">Unable to load dashboard data</p>
      </div>
    )
  }

  const riskLevelData = Object.entries(overview.vulnerabilities.by_risk_level).map(([key, value]) => ({
    name: key.charAt(0).toUpperCase() + key.slice(1),
    value: value,
    color: RISK_COLORS[key]
  }))

  const categoryData = Object.entries(overview.vulnerabilities.by_category).map(([key, value]) => ({
    name: key.charAt(0).toUpperCase() + key.slice(1),
    value: value
  }))

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-3xl font-bold text-gray-900">Dashboard</h2>
        <p className="mt-1 text-sm text-gray-500">
          Overview of network vulnerability status
        </p>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Agents"
          value={overview.agents.total}
          subtitle={`${overview.agents.online} online`}
          icon={Users}
          color="blue"
        />
        <StatCard
          title="Total Scans"
          value={overview.scans.total}
          subtitle={`${overview.scans.last_24h} in last 24h`}
          icon={Activity}
          color="green"
        />
        <StatCard
          title="Total Vulnerabilities"
          value={overview.vulnerabilities.total}
          subtitle={`${overview.vulnerabilities.by_risk_level.critical} critical`}
          icon={AlertCircle}
          color="red"
        />
        <StatCard
          title="Security Score"
          value={calculateSecurityScore(overview.vulnerabilities.by_risk_level)}
          subtitle="Based on findings"
          icon={Shield}
          color="purple"
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Vulnerabilities by Risk Level */}
        <div className="bg-white p-6 rounded-lg shadow">
          <h3 className="text-lg font-semibold text-gray-900 mb-4">
            Vulnerabilities by Risk Level
          </h3>
          <ResponsiveContainer width="100%" height={300}>
            <PieChart>
              <Pie
                data={riskLevelData}
                cx="50%"
                cy="50%"
                labelLine={false}
                label={({ name, value }) => `${name}: ${value}`}
                outerRadius={100}
                fill="#8884d8"
                dataKey="value"
              >
                {riskLevelData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Vulnerabilities by Category */}
        <div className="bg-white p-6 rounded-lg shadow">
          <h3 className="text-lg font-semibold text-gray-900 mb-4">
            Vulnerabilities by Category
          </h3>
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={categoryData}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="name" />
              <YAxis />
              <Tooltip />
              <Bar dataKey="value" fill="#3b82f6" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Scans */}
      <div className="bg-white shadow rounded-lg">
        <div className="px-6 py-4 border-b border-gray-200">
          <h3 className="text-lg font-semibold text-gray-900">Recent Scans</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-gray-200">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Agent
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Completed
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Duration
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Vulnerabilities
                </th>
              </tr>
            </thead>
            <tbody className="bg-white divide-y divide-gray-200">
              {recentScans.map((scan) => (
                <tr key={scan.scan_id}>
                  <td className="px-6 py-4 whitespace-nowrap">
                    <div className="text-sm font-medium text-gray-900">
                      {scan.agent_hostname}
                    </div>
                    <div className="text-sm text-gray-500">{scan.agent_ip}</div>
                  </td>
                  <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                    {new Date(scan.scan_completed_at).toLocaleString()}
                  </td>
                  <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                    {Math.round(scan.duration_seconds)}s
                  </td>
                  <td className="px-6 py-4 whitespace-nowrap">
                    <div className="flex space-x-2">
                      {scan.critical_count > 0 && (
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-red-100 text-red-800">
                          {scan.critical_count} Critical
                        </span>
                      )}
                      {scan.high_count > 0 && (
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-orange-100 text-orange-800">
                          {scan.high_count} High
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Critical Vulnerabilities */}
      <div className="bg-white shadow rounded-lg">
        <div className="px-6 py-4 border-b border-gray-200">
          <h3 className="text-lg font-semibold text-gray-900">Critical Vulnerabilities</h3>
        </div>
        <div className="divide-y divide-gray-200">
          {criticalVulns.map((vuln) => (
            <div key={vuln.vulnerability_id} className="px-6 py-4 hover:bg-gray-50">
              <div className="flex items-start justify-between">
                <div className="flex-1">
                  <div className="flex items-center">
                    <span
                      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                        vuln.risk_level === 'critical'
                          ? 'bg-red-100 text-red-800'
                          : 'bg-orange-100 text-orange-800'
                      }`}
                    >
                      {vuln.risk_level.toUpperCase()}
                    </span>
                    <span className="ml-2 text-xs text-gray-500">{vuln.category}</span>
                  </div>
                  <h4 className="mt-2 text-sm font-medium text-gray-900">{vuln.title}</h4>
                  <p className="mt-1 text-sm text-gray-500">
                    Affected: {vuln.affected_resource}
                  </p>
                  <p className="mt-1 text-xs text-gray-400">
                    Agent: {vuln.agent_hostname} ({vuln.agent_ip})
                  </p>
                </div>
                <div className="ml-4 text-sm text-gray-500">
                  {new Date(vuln.discovered_at).toLocaleDateString()}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

const StatCard = ({ title, value, subtitle, icon: Icon, color }) => {
  const colorClasses = {
    blue: 'bg-blue-100 text-blue-600',
    green: 'bg-green-100 text-green-600',
    red: 'bg-red-100 text-red-600',
    purple: 'bg-purple-100 text-purple-600',
  }

  return (
    <div className="bg-white overflow-hidden shadow rounded-lg">
      <div className="p-5">
        <div className="flex items-center">
          <div className={`flex-shrink-0 rounded-md p-3 ${colorClasses[color]}`}>
            <Icon className="h-6 w-6" />
          </div>
          <div className="ml-5 w-0 flex-1">
            <dl>
              <dt className="text-sm font-medium text-gray-500 truncate">{title}</dt>
              <dd className="flex items-baseline">
                <div className="text-2xl font-semibold text-gray-900">{value}</div>
              </dd>
              <dd className="text-sm text-gray-500">{subtitle}</dd>
            </dl>
          </div>
        </div>
      </div>
    </div>
  )
}

const calculateSecurityScore = (riskCounts) => {
  const total = Object.values(riskCounts).reduce((a, b) => a + b, 0)
  if (total === 0) return '100%'

  const score = 100 - (
    (riskCounts.critical * 10 +
     riskCounts.high * 5 +
     riskCounts.medium * 2 +
     riskCounts.low * 0.5) / total * 10
  )

  return `${Math.max(0, Math.min(100, Math.round(score)))}%`
}

export default Dashboard
