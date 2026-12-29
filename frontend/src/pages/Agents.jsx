import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { listAgents, listScans, createJob } from '../services/api'
import { Circle, FileText, Download, Play } from 'lucide-react'

const Agents = () => {
  const [agents, setAgents] = useState([])
  const [loading, setLoading] = useState(true)
  const [expandedAgent, setExpandedAgent] = useState(null)
  const [agentScans, setAgentScans] = useState({})
  const [loadingScans, setLoadingScans] = useState(false)
  const [startingScan, setStartingScan] = useState(null)

  useEffect(() => {
    fetchAgents()
  }, [])

  const fetchAgents = async () => {
    try {
      setLoading(true)
      const data = await listAgents()
      setAgents(data)
    } catch (error) {
      console.error('Error fetching agents:', error)
    } finally {
      setLoading(false)
    }
  }

  const fetchAgentScans = async (agentId) => {
    if (agentScans[agentId]) {
      // Already loaded
      setExpandedAgent(expandedAgent === agentId ? null : agentId)
      return
    }

    try {
      setLoadingScans(true)
      const data = await listScans(agentId, 100, 0)
      setAgentScans(prev => ({ ...prev, [agentId]: data }))
      setExpandedAgent(agentId)
    } catch (error) {
      console.error('Error fetching scans:', error)
    } finally {
      setLoadingScans(false)
    }
  }

  const handleRunScan = async (agentId) => {
    try {
      setStartingScan(agentId)
      await createJob(agentId, {
        scan_network: true,
        scan_host: true,
        scan_crypto: true
      })
      // Refresh agents to update status
      fetchAgents()
      // Optional: Give feedback that scan started
    } catch (error) {
      console.error('Error starting scan:', error)
      alert('Failed to start scan')
    } finally {
      setStartingScan(null)
    }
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
        <h2 className="text-3xl font-bold text-gray-900">Agents</h2>
        <p className="mt-1 text-sm text-gray-500">
          Manage network scanning agents
        </p>
      </div>

      <div className="bg-white shadow rounded-lg">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-gray-200">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Status
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Hostname
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  IP Address
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Last Seen
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Total Scans
                </th>
                <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="bg-white">
              {agents.map((agent) => (
                <>
                  <tr key={agent.agent_id} className="border-b border-gray-200">
                    <td className="px-6 py-4 whitespace-nowrap">
                      <div className="flex items-center">
                        <Circle
                          className={`h-2 w-2 mr-2 ${agent.status === 'online'
                              ? 'text-green-500 fill-green-500'
                              : agent.status === 'scanning'
                                ? 'text-blue-500 fill-blue-500'
                                : 'text-gray-400 fill-gray-400'
                            }`}
                        />
                        <span className="text-sm text-gray-900 capitalize">
                          {agent.status}
                        </span>
                      </div>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <div className="text-sm font-medium text-gray-900">
                        {agent.hostname}
                      </div>
                      <div className="text-sm text-gray-500">{agent.agent_id.substring(0, 8)}</div>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {agent.ip_address}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {new Date(agent.last_seen).toLocaleString()}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {agent.total_scans_completed}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm">
                      <button
                        onClick={() => fetchAgentScans(agent.agent_id)}
                        className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
                      >
                        <FileText className="w-4 h-4" />
                        {expandedAgent === agent.agent_id ? 'Hide Scans' : 'View Scans'}
                      </button>

                      {agent.status === 'online' && (
                        <button
                          onClick={() => handleRunScan(agent.agent_id)}
                          disabled={startingScan === agent.agent_id}
                          className={`inline-flex items-center gap-2 px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors ml-2 ${startingScan === agent.agent_id ? 'opacity-50 cursor-not-allowed' : ''
                            }`}
                        >
                          {startingScan === agent.agent_id ? (
                            <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                          ) : (
                            <Play className="w-4 h-4" />
                          )}
                          Run Scan
                        </button>
                      )}
                    </td>
                  </tr>

                  {expandedAgent === agent.agent_id && (
                    <tr>
                      <td colSpan="6" className="px-0 py-0">
                        <div className="bg-gray-50 border-y border-gray-200">
                          {loadingScans ? (
                            <div className="flex items-center justify-center py-8">
                              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
                            </div>
                          ) : agentScans[agent.agent_id]?.length > 0 ? (
                            <div className="p-6 space-y-4">
                              <h4 className="text-lg font-semibold text-gray-900">Scan Reports</h4>
                              <div className="grid grid-cols-1 gap-4">
                                {agentScans[agent.agent_id].map((scan) => (
                                  <div key={scan.scan_id} className="bg-white border border-gray-300 rounded-lg p-4">
                                    <div className="flex items-center justify-between">
                                      <div className="flex-1">
                                        <div className="flex items-center gap-4 mb-2">
                                          <span className="text-sm font-medium text-gray-900">
                                            {new Date(scan.scan_started_at).toLocaleString()}
                                          </span>
                                          <span className="text-2xl font-bold text-gray-900">
                                            {scan.total_vulnerabilities} findings
                                          </span>
                                        </div>
                                        <div className="flex gap-2">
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
                                          {scan.medium_count > 0 && (
                                            <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-yellow-100 text-yellow-800">
                                              {scan.medium_count} Medium
                                            </span>
                                          )}
                                        </div>
                                      </div>
                                      <div className="flex gap-2">
                                        <Link
                                          to={`/scans/${scan.scan_id}`}
                                          className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
                                        >
                                          <FileText className="w-4 h-4" />
                                          View Report
                                        </Link>
                                        <a
                                          href={`${import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'}/scans/${scan.scan_id}/report?format=pdf`}
                                          download
                                          className="inline-flex items-center gap-2 px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors"
                                        >
                                          <Download className="w-4 h-4" />
                                          PDF
                                        </a>
                                        <a
                                          href={`${import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'}/scans/${scan.scan_id}/report?format=json`}
                                          download
                                          className="inline-flex items-center gap-2 px-4 py-2 bg-gray-600 text-white rounded-lg hover:bg-gray-700 transition-colors"
                                        >
                                          <Download className="w-4 h-4" />
                                          JSON
                                        </a>
                                      </div>
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          ) : (
                            <div className="text-center py-8 text-gray-500">
                              No scans found for this agent
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </>
              ))}
            </tbody>
          </table>
          {agents.length === 0 && (
            <div className="text-center py-12">
              <p className="text-gray-500">No agents registered yet</p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

export default Agents
