import { Routes, Route } from 'react-router-dom'
import Dashboard from './pages/Dashboard'
import Agents from './pages/Agents'
import Scans from './pages/Scans'
import ScanDetail from './pages/ScanDetail'
import Vulnerabilities from './pages/Vulnerabilities'
import DeployAgent from './pages/DeployAgent'
import Layout from './components/Layout'

function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/agents" element={<Agents />} />
        <Route path="/scans" element={<Scans />} />
        <Route path="/scans/:scanId" element={<ScanDetail />} />
        <Route path="/vulnerabilities" element={<Vulnerabilities />} />
        <Route path="/deploy" element={<DeployAgent />} />
      </Routes>
    </Layout>
  )
}

export default App
