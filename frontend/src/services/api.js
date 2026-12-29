import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Dashboard API
export const getDashboardOverview = async () => {
  const response = await api.get('/dashboard/overview');
  return response.data;
};

export const getRecentScans = async (limit = 10) => {
  const response = await api.get('/dashboard/recent-scans', { params: { limit } });
  return response.data;
};

export const getCriticalVulnerabilities = async (limit = 20) => {
  const response = await api.get('/dashboard/critical-vulnerabilities', { params: { limit } });
  return response.data;
};

export const getAgentHealth = async () => {
  const response = await api.get('/dashboard/agent-health');
  return response.data;
};

export const getScanTrends = async (days = 7) => {
  const response = await api.get('/dashboard/trends/scans', { params: { days } });
  return response.data;
};

export const getVulnerabilityTrends = async (days = 7) => {
  const response = await api.get('/dashboard/trends/vulnerabilities', { params: { days } });
  return response.data;
};

// Agents API
export const createJob = async (agentId, config) => {
  const response = await api.post(`/agents/${agentId}/jobs`, { config })
  return response.data
}

export const listAgents = async (status = null) => {
  const response = await api.get('/agents', { params: { status } });
  return response.data;
};

export const getAgent = async (agentId) => {
  const response = await api.get(`/agents/${agentId}`);
  return response.data;
};

export const deleteAgent = async (agentId) => {
  const response = await api.delete(`/agents/${agentId}`);
  return response.data;
};

// Scans API
export const listScans = async (agentId = null, limit = 100, offset = 0) => {
  const response = await api.get('/scans', { params: { agent_id: agentId, limit, offset } });
  return response.data;
};

export const getScan = async (scanId) => {
  const response = await api.get(`/scans/${scanId}`);
  return response.data;
};

export const getScanById = async (scanId) => {
  const response = await api.get(`/scans/${scanId}`);
  return response.data;
};

export const deleteScan = async (scanId) => {
  const response = await api.delete(`/scans/${scanId}`);
  return response.data;
};

// Vulnerabilities API
export const listVulnerabilities = async (filters = {}) => {
  const { riskLevel, category, agentId, search, limit = 100, offset = 0 } = filters;
  const response = await api.get('/vulnerabilities', {
    params: {
      risk_level: riskLevel,
      category,
      agent_id: agentId,
      search,
      limit,
      offset
    }
  });
  return response.data;
};

export const getVulnerability = async (vulnId) => {
  const response = await api.get(`/vulnerabilities/${vulnId}`);
  return response.data;
};

export const getVulnerabilityStatsByRisk = async (agentId = null) => {
  const response = await api.get('/vulnerabilities/stats/by-risk-level', {
    params: { agent_id: agentId }
  });
  return response.data;
};

export const getVulnerabilityStatsByCategory = async (agentId = null) => {
  const response = await api.get('/vulnerabilities/stats/by-category', {
    params: { agent_id: agentId }
  });
  return response.data;
};

export const getVulnerabilityStatsByType = async (category = null, agentId = null, limit = 20) => {
  const response = await api.get('/vulnerabilities/stats/by-type', {
    params: { category, agent_id: agentId, limit }
  });
  return response.data;
};

export default api;
