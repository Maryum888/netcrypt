import { useEffect, useState } from 'react'
import { listVulnerabilities } from '../services/api'

const Vulnerabilities = () => {
  const [vulnerabilities, setVulnerabilities] = useState([])
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({
    riskLevel: '',
    category: '',
  })

  useEffect(() => {
    fetchVulnerabilities()
  }, [filters])

  const fetchVulnerabilities = async () => {
    try {
      setLoading(true)
      const data = await listVulnerabilities(filters)
      setVulnerabilities(data)
    } catch (error) {
      console.error('Error fetching vulnerabilities:', error)
    } finally {
      setLoading(false)
    }
  }

  const getRiskColor = (risk) => {
    const colors = {
      critical: 'bg-red-100 text-red-800',
      high: 'bg-orange-100 text-orange-800',
      medium: 'bg-yellow-100 text-yellow-800',
      low: 'bg-blue-100 text-blue-800',
      info: 'bg-gray-100 text-gray-800',
    }
    return colors[risk] || colors.info
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-3xl font-bold text-gray-900">Vulnerabilities</h2>
        <p className="mt-1 text-sm text-gray-500">
          Browse and filter vulnerability findings
        </p>
      </div>

      {/* Filters */}
      <div className="bg-white shadow rounded-lg p-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Risk Level
            </label>
            <select
              value={filters.riskLevel}
              onChange={(e) => setFilters({ ...filters, riskLevel: e.target.value })}
              className="block w-full rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500"
            >
              <option value="">All Levels</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Category
            </label>
            <select
              value={filters.category}
              onChange={(e) => setFilters({ ...filters, category: e.target.value })}
              className="block w-full rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500"
            >
              <option value="">All Categories</option>
              <option value="crypto">Cryptographic</option>
              <option value="network">Network</option>
              <option value="host">Host</option>
            </select>
          </div>
        </div>
      </div>

      {/* Vulnerabilities List */}
      <div className="bg-white shadow rounded-lg divide-y divide-gray-200">
        {vulnerabilities.map((vuln) => (
          <div key={vuln.id} className="p-6 hover:bg-gray-50">
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center space-x-2">
                  <span
                    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${getRiskColor(
                      vuln.risk_level
                    )}`}
                  >
                    {vuln.risk_level.toUpperCase()}
                  </span>
                  <span className="text-xs text-gray-500">{vuln.category}</span>
                  <span className="text-xs text-gray-500">•</span>
                  <span className="text-xs text-gray-500">
                    {vuln.type.replace(/_/g, ' ')}
                  </span>
                </div>
                <h3 className="mt-2 text-lg font-medium text-gray-900">
                  {vuln.title}
                </h3>
                <p className="mt-1 text-sm text-gray-600">{vuln.description}</p>
                <div className="mt-2 flex items-center space-x-4 text-sm text-gray-500">
                  <span>Affected: {vuln.affected_resource}</span>
                  {vuln.port && <span>Port: {vuln.port}</span>}
                  {vuln.protocol && <span>Protocol: {vuln.protocol}</span>}
                </div>
                {vuln.cve_ids && vuln.cve_ids.length > 0 && (
                  <div className="mt-2 flex items-center space-x-2">
                    <span className="text-sm text-gray-500">CVE:</span>
                    {vuln.cve_ids.map((cve) => (
                      <span
                        key={cve}
                        className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-gray-100 text-gray-800"
                      >
                        {cve}
                      </span>
                    ))}
                  </div>
                )}
                <div className="mt-3 p-3 bg-blue-50 rounded-md">
                  <h4 className="text-sm font-medium text-blue-900">Remediation:</h4>
                  <p className="mt-1 text-sm text-blue-800">{vuln.remediation}</p>
                </div>
              </div>
              <div className="ml-4 text-sm text-gray-500">
                {new Date(vuln.discovered_at).toLocaleDateString()}
              </div>
            </div>
          </div>
        ))}
        {vulnerabilities.length === 0 && (
          <div className="text-center py-12">
            <p className="text-gray-500">No vulnerabilities found</p>
          </div>
        )}
      </div>
    </div>
  )
}

export default Vulnerabilities
