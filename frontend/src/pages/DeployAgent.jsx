import { useState, useEffect } from 'react'
import { Download, Copy, Check, AlertCircle, Terminal, Shield } from 'lucide-react'

const DeployAgent = () => {
  const [serverIP, setServerIP] = useState('')
  const [detectedIP, setDetectedIP] = useState('')
  const [copied, setCopied] = useState(false)
  const [downloading, setDownloading] = useState(false)

  useEffect(() => {
    // Try to detect server IP from backend
    detectServerIP()
  }, [])

  const detectServerIP = async () => {
    try {
      const apiBaseUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'
      const response = await fetch(`${apiBaseUrl}/agent/server-ip`)
      if (response.ok) {
        const data = await response.json()
        setDetectedIP(data.server_ip)
        setServerIP(data.server_ip)
        console.log('Auto-detected server IP:', data.server_ip)
      } else {
        // Fallback
        setDetectedIP('localhost')
        setServerIP('localhost')
      }
    } catch (error) {
      console.error('Error detecting IP:', error)
      setDetectedIP('localhost')
      setServerIP('localhost')
    }
  }

  const downloadAgent = async () => {
    setDownloading(true)
    try {
      const ip = serverIP || detectedIP || 'localhost'

      // Download from API - always use localhost:8000 for API calls
      // The server_ip parameter is what gets embedded in the script
      const apiKey = 'agent-api-key-change-this-in-production' // Should come from settings
      const apiBaseUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'

      const response = await fetch(
        `${apiBaseUrl}/agent/download-script?server_ip=${ip}`,
        {
          headers: {
            'X-API-Key': apiKey
          }
        }
      )

      if (!response.ok) {
        throw new Error('Failed to download agent script')
      }

      const blob = await response.blob()
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `netcrypt_agent_${ip.replace(/\./g, '_')}.py`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      window.URL.revokeObjectURL(url)
    } catch (error) {
      console.error('Download error:', error)
      alert('Failed to download agent. Please check console for details.')
    } finally {
      setDownloading(false)
    }
  }

  const copyCommand = (command) => {
    navigator.clipboard.writeText(command)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const deploymentCommand = `python3 netcrypt_agent_${(serverIP || detectedIP || 'localhost').replace(/\./g, '_')}.py`

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="border-b border-gray-200 pb-4">
        <h1 className="text-2xl font-bold text-gray-900 flex items-center gap-2">
          <Shield className="w-8 h-8 text-blue-600" />
          Deploy Standalone Agent
        </h1>
        <p className="text-gray-600 mt-2">
          Download and deploy the zero-dependency vulnerability scanner to any host
        </p>
      </div>

      {/* Info Banner */}
      <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <AlertCircle className="w-5 h-5 text-blue-600 mt-0.5" />
          <div>
            <h3 className="font-semibold text-blue-900">No Installation Required</h3>
            <p className="text-sm text-blue-700 mt-1">
              This agent requires only Python 3.6+. No pip packages, no nmap, no external dependencies.
              Just download, copy to target host, and run!
            </p>
          </div>
        </div>
      </div>

      {/* Configuration */}
      <div className="bg-white border border-gray-200 rounded-lg p-6 space-y-4">
        <h2 className="text-lg font-semibold text-gray-900">Step 1: Configure Server IP</h2>

        <div className="space-y-2">
          <label className="block text-sm font-medium text-gray-700">
            Admin Server IP/Hostname
          </label>
          <input
            type="text"
            value={serverIP}
            onChange={(e) => setServerIP(e.target.value)}
            placeholder={detectedIP || "192.168.1.100"}
            className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          />
          <p className="text-xs text-gray-500">
            This should be the IP address where this admin dashboard is running
            {detectedIP && ` (auto-detected: ${detectedIP})`}
          </p>
        </div>

        <button
          onClick={downloadAgent}
          disabled={downloading || !serverIP}
          className={`w-full flex items-center justify-center gap-2 px-6 py-3 rounded-lg font-medium transition-colors ${
            downloading || !serverIP
              ? 'bg-gray-300 text-gray-500 cursor-not-allowed'
              : 'bg-blue-600 text-white hover:bg-blue-700'
          }`}
        >
          <Download className="w-5 h-5" />
          {downloading ? 'Generating...' : 'Download Agent Script'}
        </button>
      </div>

      {/* Features */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">What This Agent Scans</h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="space-y-2">
            <h3 className="font-medium text-gray-900 flex items-center gap-2">
              <div className="w-2 h-2 bg-red-500 rounded-full"></div>
              Cryptographic Vulnerabilities
            </h3>
            <ul className="text-sm text-gray-600 space-y-1 ml-4">
              <li>• Expired SSL certificates</li>
              <li>• Weak TLS versions (SSLv3, TLS 1.0/1.1)</li>
              <li>• Weak cipher suites</li>
              <li>• Self-signed certificates</li>
            </ul>
          </div>

          <div className="space-y-2">
            <h3 className="font-medium text-gray-900 flex items-center gap-2">
              <div className="w-2 h-2 bg-orange-500 rounded-full"></div>
              Network Vulnerabilities
            </h3>
            <ul className="text-sm text-gray-600 space-y-1 ml-4">
              <li>• Insecure services (FTP, Telnet, HTTP)</li>
              <li>• Exposed databases (MySQL, PostgreSQL, MongoDB)</li>
              <li>• Risky RDP/VNC exposure</li>
              <li>• Firewall disabled</li>
              <li>• Weak WiFi encryption</li>
            </ul>
          </div>

          <div className="space-y-2">
            <h3 className="font-medium text-gray-900 flex items-center gap-2">
              <div className="w-2 h-2 bg-yellow-500 rounded-full"></div>
              Host Vulnerabilities
            </h3>
            <ul className="text-sm text-gray-600 space-y-1 ml-4">
              <li>• End-of-life OS versions</li>
              <li>• Outdated software packages</li>
              <li>• SMBv1 enabled (EternalBlue)</li>
              <li>• SSH misconfigurations</li>
              <li>• Disabled security features</li>
            </ul>
          </div>
        </div>
      </div>

      {/* Deployment Instructions */}
      <div className="bg-white border border-gray-200 rounded-lg p-6 space-y-4">
        <h2 className="text-lg font-semibold text-gray-900">Step 2: Deploy to Target Host</h2>

        <div className="space-y-3">
          <div>
            <h3 className="text-sm font-medium text-gray-700 mb-2">Option A: SSH Transfer</h3>
            <div className="bg-gray-900 text-gray-100 p-4 rounded-lg font-mono text-sm space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-green-400"># Transfer to target host</span>
              </div>
              <div className="flex items-center justify-between group">
                <span>scp netcrypt_agent_*.py user@target-host:~/</span>
                <button
                  onClick={() => copyCommand('scp netcrypt_agent_*.py user@target-host:~/')}
                  className="opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  {copied ? <Check className="w-4 h-4 text-green-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
              <div className="text-green-400 mt-2">
                # SSH and run
              </div>
              <div>ssh user@target-host</div>
              <div className="flex items-center justify-between group">
                <span>{deploymentCommand}</span>
                <button
                  onClick={() => copyCommand(deploymentCommand)}
                  className="opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  {copied ? <Check className="w-4 h-4 text-green-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>

          <div>
            <h3 className="text-sm font-medium text-gray-700 mb-2">Option B: Manual Copy</h3>
            <ol className="text-sm text-gray-600 space-y-2 ml-4">
              <li>1. Copy the downloaded .py file to USB drive or shared folder</li>
              <li>2. Transfer to target machine</li>
              <li>3. Open terminal/command prompt on target machine</li>
              <li>4. Navigate to the file location</li>
              <li>5. Run: <code className="bg-gray-100 px-2 py-1 rounded">python3 netcrypt_agent_*.py</code></li>
            </ol>
          </div>

          <div>
            <h3 className="text-sm font-medium text-gray-700 mb-2">Option C: Curl Download (if server is accessible)</h3>
            <div className="bg-gray-900 text-gray-100 p-4 rounded-lg font-mono text-sm">
              <div className="text-green-400"># On target host:</div>
              <div className="mt-2">
                curl -H "X-API-Key: agent-api-key-change-this-in-production" \
              </div>
              <div className="ml-4">
                "http://{serverIP || detectedIP}:8000/api/v1/agent/download-script?server_ip={serverIP || detectedIP}" \
              </div>
              <div className="ml-4">
                -o netcrypt_agent.py
              </div>
              <div className="mt-2">python3 netcrypt_agent.py</div>
            </div>
          </div>
        </div>
      </div>

      {/* Expected Output */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4 flex items-center gap-2">
          <Terminal className="w-5 h-5" />
          Expected Output
        </h2>

        <div className="bg-gray-900 text-gray-100 p-4 rounded-lg font-mono text-xs space-y-1">
          <div className="text-blue-400">╔══════════════════════════════════════════════════════════╗</div>
          <div className="text-blue-400">║  NetCrypt Deep Standalone Agent - Comprehensive Scan    ║</div>
          <div className="text-blue-400">╚══════════════════════════════════════════════════════════╝</div>
          <div className="mt-2">Agent ID:   a1b2c3d4-e5f6-...</div>
          <div>Hostname:   target-machine</div>
          <div>IP Address: 192.168.1.105</div>
          <div className="mt-2 text-yellow-400">[1/5] Cryptographic Vulnerability Scanning</div>
          <div className="ml-4 text-gray-400">[CRYPTO] Scanning SSL/TLS certificates...</div>
          <div className="ml-4">    → Found 2 crypto issues</div>
          <div className="mt-2 text-yellow-400">[2/5] Network Vulnerability Scanning</div>
          <div className="ml-4 text-gray-400">[NETWORK] Scanning network ports and services...</div>
          <div className="ml-4">    → Found 5 network issues</div>
          <div className="mt-2 text-green-400">✓ Results submitted successfully</div>
          <div className="mt-2">Total Vulnerabilities: 12</div>
          <div className="ml-2 text-red-400">Critical: 2</div>
          <div className="ml-2 text-orange-400">High:     5</div>
          <div className="ml-2 text-yellow-400">Medium:   5</div>
        </div>
      </div>

      {/* View Results */}
      <div className="bg-gradient-to-r from-blue-50 to-indigo-50 border border-blue-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-2">Step 3: View Results</h2>
        <p className="text-gray-700 mb-4">
          After the agent completes its scan, results will appear automatically in the dashboard.
        </p>
        <div className="flex gap-3">
          <a
            href="/agents"
            className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
          >
            View Agents
          </a>
          <a
            href="/scans"
            className="px-4 py-2 bg-white border border-gray-300 text-gray-700 rounded-lg hover:bg-gray-50 transition-colors"
          >
            View Scans
          </a>
          <a
            href="/vulnerabilities"
            className="px-4 py-2 bg-white border border-gray-300 text-gray-700 rounded-lg hover:bg-gray-50 transition-colors"
          >
            View Vulnerabilities
          </a>
        </div>
      </div>
    </div>
  )
}

export default DeployAgent
