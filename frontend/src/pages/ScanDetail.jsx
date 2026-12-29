import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { ArrowLeft, Download, AlertTriangle, Shield, Server, Clock, FileJson, FileText } from 'lucide-react'
import { getScanById } from '../services/api'

const RiskAnalysisModal = ({ vuln, onClose }) => {
  if (!vuln) return null

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-4">
      <div className="bg-white rounded-xl shadow-2xl max-w-2xl w-full overflow-hidden">
        <div className="bg-gray-50 px-6 py-4 border-b border-gray-200 flex justify-between items-center">
          <h3 className="text-lg font-bold text-gray-900 flex items-center gap-2">
            <Server className="w-5 h-5 text-blue-600" />
            Quantum Risk Analysis
          </h3>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600">
            <span className="text-2xl">&times;</span>
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Current Status */}
          <div className="flex items-start gap-4 p-4 bg-gray-50 rounded-lg border border-gray-100">
            <div className={`p-3 rounded-full ${vuln.is_quantum_safe ? 'bg-green-100 text-green-600' : 'bg-red-100 text-red-600'}`}>
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h4 className="font-semibold text-gray-900">Current Algorithm</h4>
              <p className="font-mono text-lg text-gray-700 mt-1">{vuln.encryption_algorithm}</p>
              <p className={`text-sm font-medium mt-1 ${vuln.is_quantum_safe ? 'text-green-600' : 'text-red-600'}`}>
                {vuln.is_quantum_safe ? 'Quantum Resistant' : 'Vulnerable to Quantum Computing'}
              </p>
            </div>
          </div>

          {/* Explanation */}
          <div className="space-y-2">
            <h4 className="font-semibold text-gray-900 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-orange-500" />
              Detailed Vulnerability Explanation
            </h4>
            <div className="text-gray-700 bg-orange-50 p-4 rounded-lg border border-orange-100 text-sm leading-relaxed">
              {vuln.pqc_explanation || "Using older cryptographic standards that are mathematically vulnerable to Shor's algorithm, which allows quantum computers to efficiently derive private keys from public keys."}
            </div>
          </div>

          {/* Recommendation */}
          <div className="space-y-2">
            <h4 className="font-semibold text-gray-900 flex items-center gap-2">
              <Shield className="w-4 h-4 text-purple-600" />
              NIST PQC Recommendation
            </h4>
            <div className="bg-purple-50 p-4 rounded-lg border border-purple-100">
              <p className="text-purple-900 font-medium">{vuln.pqc_recommendation || "Upgrade to NIST-standardized Post-Quantum algorithms."}</p>
            </div>
          </div>
        </div>

        <div className="bg-gray-50 px-6 py-4 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 bg-white border border-gray-300 rounded-lg text-gray-700 hover:bg-gray-100 transition-colors"
          >
            Close Analysis
          </button>
        </div>
      </div>
    </div>
  )
}

const ScanDetail = () => {
  const { scanId } = useParams()
  const [scan, setScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [downloading, setDownloading] = useState(false)
  const [selectedPqcVuln, setSelectedPqcVuln] = useState(null)

  useEffect(() => {
    fetchScanDetail()
  }, [scanId])

  const fetchScanDetail = async () => {
    try {
      setLoading(true)
      const data = await getScanById(scanId)
      setScan(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const downloadReport = async (format) => {
    setDownloading(true)
    try {
      const apiBaseUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'
      const response = await fetch(`${apiBaseUrl}/scans/${scanId}/report?format=${format}`)

      if (!response.ok) throw new Error('Failed to download report')

      const blob = await response.blob()
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `scan_${scanId}_report.${format}`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      window.URL.revokeObjectURL(url)
    } catch (err) {
      alert('Failed to download report: ' + err.message)
    } finally {
      setDownloading(false)
    }
  }

  const getRiskColor = (risk) => {
    const colors = {
      critical: 'bg-red-100 text-red-800 border-red-200',
      high: 'bg-orange-100 text-orange-800 border-orange-200',
      medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
      low: 'bg-blue-100 text-blue-800 border-blue-200',
      info: 'bg-gray-100 text-gray-800 border-gray-200'
    }
    return colors[risk] || colors.info
  }

  const getRiskBadgeColor = (risk) => {
    const colors = {
      critical: 'bg-red-600 text-white',
      high: 'bg-orange-600 text-white',
      medium: 'bg-yellow-600 text-white',
      low: 'bg-blue-600 text-white',
      info: 'bg-gray-600 text-white'
    }
    return colors[risk] || colors.info
  }

  if (loading) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    )
  }

  if (error || !scan) {
    return (
      <div className="bg-red-50 border border-red-200 rounded-lg p-4">
        <p className="text-red-800">Error loading scan details: {error || 'Scan not found'}</p>
      </div>
    )
  }

  const vulnerabilitiesByRisk = {
    critical: scan.vulnerabilities?.filter(v => v.risk_level === 'critical') || [],
    high: scan.vulnerabilities?.filter(v => v.risk_level === 'high') || [],
    medium: scan.vulnerabilities?.filter(v => v.risk_level === 'medium') || [],
    low: scan.vulnerabilities?.filter(v => v.risk_level === 'low') || [],
    info: scan.vulnerabilities?.filter(v => v.risk_level === 'info') || []
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Link
            to="/scans"
            className="flex items-center gap-2 text-gray-600 hover:text-gray-900 transition-colors"
          >
            <ArrowLeft className="w-5 h-5" />
            Back to Scans
          </Link>
          <h1 className="text-2xl font-bold text-gray-900">Scan Details</h1>
        </div>

        <div className="flex gap-2">
          <button
            onClick={() => downloadReport('json')}
            disabled={downloading}
            className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors disabled:bg-gray-400"
          >
            <FileJson className="w-4 h-4" />
            Download JSON
          </button>
          <button
            onClick={() => downloadReport('pdf')}
            disabled={downloading}
            className="flex items-center gap-2 px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors disabled:bg-gray-400"
          >
            <FileText className="w-4 h-4" />
            Download PDF
          </button>
        </div>
      </div>

      {/* Scan Info Card */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          <div>
            <div className="flex items-center gap-2 text-gray-600 mb-1">
              <Server className="w-4 h-4" />
              <span className="text-sm font-medium">Agent</span>
            </div>
            <p className="text-lg font-semibold text-gray-900">{scan.agent_hostname}</p>
            <p className="text-sm text-gray-500">{scan.agent_ip}</p>
          </div>

          <div>
            <div className="flex items-center gap-2 text-gray-600 mb-1">
              <Clock className="w-4 h-4" />
              <span className="text-sm font-medium">Scan Time</span>
            </div>
            <p className="text-sm text-gray-900">
              {new Date(scan.scan_started_at).toLocaleString()}
            </p>
            <p className="text-xs text-gray-500">
              Duration: {scan.scan_completed_at && scan.scan_started_at ?
                Math.round((new Date(scan.scan_completed_at) - new Date(scan.scan_started_at)) / 1000) : 0}s
            </p>
          </div>

          <div>
            <div className="flex items-center gap-2 text-gray-600 mb-1">
              <Shield className="w-4 h-4" />
              <span className="text-sm font-medium">Operating System</span>
            </div>
            <p className="text-sm text-gray-900">{scan.os_info?.os || 'Unknown'}</p>
            <p className="text-xs text-gray-500">{scan.os_info?.version || ''}</p>
          </div>

          <div>
            <div className="flex items-center gap-2 text-gray-600 mb-1">
              <AlertTriangle className="w-4 h-4" />
              <span className="text-sm font-medium">Total Findings</span>
            </div>
            <p className="text-3xl font-bold text-gray-900">{scan.total_vulnerabilities || 0}</p>
          </div>
        </div>
      </div>

      {/* Risk Summary */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">Risk Summary</h2>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <div className="text-center p-4 bg-red-50 rounded-lg border border-red-200">
            <div className="text-3xl font-bold text-red-600">{scan.critical_count || 0}</div>
            <div className="text-sm text-red-800 mt-1">Critical</div>
          </div>
          <div className="text-center p-4 bg-orange-50 rounded-lg border border-orange-200">
            <div className="text-3xl font-bold text-orange-600">{scan.high_count || 0}</div>
            <div className="text-sm text-orange-800 mt-1">High</div>
          </div>
          <div className="text-center p-4 bg-yellow-50 rounded-lg border border-yellow-200">
            <div className="text-3xl font-bold text-yellow-600">{scan.medium_count || 0}</div>
            <div className="text-sm text-yellow-800 mt-1">Medium</div>
          </div>
          <div className="text-center p-4 bg-blue-50 rounded-lg border border-blue-200">
            <div className="text-3xl font-bold text-blue-600">{scan.low_count || 0}</div>
            <div className="text-sm text-blue-800 mt-1">Low</div>
          </div>
          <div className="text-center p-4 bg-gray-50 rounded-lg border border-gray-200">
            <div className="text-3xl font-bold text-gray-600">{scan.info_count || 0}</div>
            <div className="text-sm text-gray-800 mt-1">Info</div>
          </div>
        </div>
      </div>

      {/* Vulnerabilities List */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-gray-200">
          <h2 className="text-lg font-semibold text-gray-900">Vulnerabilities</h2>
        </div>

        <div className="divide-y divide-gray-200">
          {['critical', 'high', 'medium', 'low', 'info'].map(riskLevel => {
            const vulns = vulnerabilitiesByRisk[riskLevel]
            if (vulns.length === 0) return null

            return (
              <div key={riskLevel}>
                {vulns.map((vuln, idx) => (
                  <div key={idx} className={`p-6 hover:bg-gray-50 transition-colors ${getRiskColor(riskLevel)} border-l-4`}>
                    <div className="flex items-start justify-between mb-3">
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <span className={`px-3 py-1 rounded-full text-xs font-semibold uppercase ${getRiskBadgeColor(riskLevel)}`}>
                            {riskLevel}
                          </span>
                          <span className="px-3 py-1 rounded-full text-xs font-medium bg-gray-100 text-gray-700">
                            {vuln.category}
                          </span>
                          {vuln.encryption_algorithm && (
                            <span className={`px-3 py-1 rounded-full text-xs font-medium ${vuln.is_quantum_safe
                                ? 'bg-green-100 text-green-800 border border-green-200'
                                : 'bg-purple-100 text-purple-800 border border-purple-200'
                              }`}>
                              {vuln.is_quantum_safe ? 'Quantum Safe' : 'Quantum Vulnerable'}
                            </span>
                          )}
                        </div>
                        <h3 className="text-lg font-semibold text-gray-900 mb-2">
                          {vuln.title}
                        </h3>
                        <p className="text-gray-700 mb-3">
                          {vuln.description}
                        </p>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                          <div>
                            <span className="font-medium text-gray-700">Affected Resource:</span>
                            <p className="text-gray-600 font-mono">{vuln.affected_resource}</p>
                          </div>

                          {vuln.port && (
                            <div>
                              <span className="font-medium text-gray-700">Port:</span>
                              <p className="text-gray-600 font-mono">{vuln.port}</p>
                            </div>
                          )}

                          {vuln.cve_ids && vuln.cve_ids.length > 0 && (
                            <div>
                              <span className="font-medium text-gray-700">CVE:</span>
                              <p className="text-gray-600">{vuln.cve_ids.join(', ')}</p>
                            </div>
                          )}

                          {vuln.cwe_ids && vuln.cwe_ids.length > 0 && (
                            <div>
                              <span className="font-medium text-gray-700">CWE:</span>
                              <p className="text-gray-600">{vuln.cwe_ids.join(', ')}</p>
                            </div>
                          )}
                        </div>

                        <div className="mt-4 p-4 bg-blue-50 border border-blue-200 rounded-lg">
                          <h4 className="font-semibold text-blue-900 mb-2 flex items-center gap-2">
                            <Shield className="w-4 h-4" />
                            Remediation
                          </h4>
                          <p className="text-blue-800 text-sm">{vuln.remediation}</p>

                          {vuln.pqc_recommendation && (
                            <div className="mt-3 pt-3 border-t border-blue-200">
                              <h5 className="font-semibold text-purple-900 mb-1 text-xs uppercase tracking-wide">
                                Post-Quantum Recommendation
                              </h5>
                              <p className="text-purple-800 text-sm mb-2">
                                {vuln.pqc_recommendation}
                              </p>
                              <button
                                onClick={() => setSelectedPqcVuln(vuln)}
                                className="text-xs font-medium text-purple-700 hover:text-purple-900 underline flex items-center gap-1"
                              >
                                Could be broken by Quantum Computers? See Analysis &rarr;
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )
          })}

          {scan.vulnerabilities?.length === 0 && (
            <div className="p-8 text-center text-gray-500">
              <Shield className="w-12 h-12 mx-auto mb-3 text-green-500" />
              <p className="text-lg font-medium">No vulnerabilities found!</p>
              <p className="text-sm">This system appears to be secure.</p>
            </div>
          )}
        </div>
      </div>

      {/* PQC Modal */}
      {selectedPqcVuln && (
        <RiskAnalysisModal
          vuln={selectedPqcVuln}
          onClose={() => setSelectedPqcVuln(null)}
        />
      )}
    </div>
  )
}

export default ScanDetail
