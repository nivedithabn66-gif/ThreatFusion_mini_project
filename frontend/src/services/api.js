import axios from 'axios';

const BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

const apiClient = axios.create({
  baseURL: BASE_URL,
  timeout: 30000,
});

function extractErrorMessage(err) {
  if (err.response?.data?.error) {
    return err.response.data.error;
  }
  if (err.code === 'ECONNABORTED') {
    return 'Request timed out while waiting for the ThreatFusion AI backend.';
  }
  if (!err.response) {
    return 'Unable to reach the ThreatFusion AI backend. Verify the Flask server is running and VITE_API_BASE_URL is configured.';
  }
  return `Server responded with status ${err.response.status}.`;
}

export async function fetchHealth() {
  try {
    const { data } = await apiClient.get('/api/health');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanUrl(url) {
  try {
    const { data } = await apiClient.post('/api/url/scan', { url });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanEmail({ subject, body }) {
  try {
    const { data } = await apiClient.post('/api/email/scan', { subject, body });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanNetworkJson(flowPayload) {
  try {
    const { data } = await apiClient.post('/api/network/scan', flowPayload);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanNetworkCsv(file, onProgress) {
  try {
    const formData = new FormData();
    formData.append('file', file);
    const { data } = await apiClient.post('/api/network/scan', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: (evt) => {
        if (onProgress && evt.total) {
          onProgress(Math.round((evt.loaded * 100) / evt.total));
        }
      },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Explainable AI
export async function explainUrl(url) {
  try {
    const { data } = await apiClient.post('/api/explain/url', { url });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function explainEmail({ subject, body }) {
  try {
    const { data } = await apiClient.post('/api/explain/email', { subject, body });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function explainNetwork(flowPayload) {
  try {
    const { data } = await apiClient.post('/api/explain/network', flowPayload);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Threat Intelligence & Graph
export async function fetchIntelligenceOverview() {
  try {
    const { data } = await apiClient.get('/api/intelligence/overview');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchIncidents() {
  try {
    const { data } = await apiClient.get('/api/intelligence/incidents');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchIncidentDetail(incidentId) {
  try {
    const { data } = await apiClient.get(`/api/intelligence/incidents/${incidentId}`);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function submitIncidentFeedback(incidentId, verdict, notes = '') {
  try {
    const { data } = await apiClient.post(`/api/intelligence/incidents/${incidentId}/feedback`, {
      verdict,
      notes,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function correlateIndicator(indicator) {
  try {
    const { data } = await apiClient.post('/api/intelligence/correlate', { indicator });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchThreatGraph(module = 'all', severity = 'all') {
  try {
    const { data } = await apiClient.get('/api/intelligence/graph', {
      params: { module, severity },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// AI Security Copilot
export async function askCopilot(question, incidentId = null) {
  try {
    const { data } = await apiClient.post('/api/copilot/chat', {
      question,
      incident_id: incidentId,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Live SOC Monitoring
export async function fetchMonitoringFeed(module = 'all', severity = 'all') {
  try {
    const { data } = await apiClient.get('/api/monitoring/feed', {
      params: { module, severity },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Universal Auto-Detect Scanner & Tested Data Store
export async function scanAuto(input) {
  try {
    const { data } = await apiClient.post('/api/scan/auto', { input });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchTestedData(module = 'all', limit = 100) {
  try {
    const { data } = await apiClient.get('/api/tested-data', {
      params: { module, limit },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function labelTestedSample(sampleId, analystLabel) {
  try {
    const { data } = await apiClient.post(`/api/tested-data/${sampleId}/label`, {
      analyst_label: analystLabel,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function trainCandidateFromTested(module, useModelPredictions = true) {
  try {
    const { data } = await apiClient.post('/api/tested-data/train-candidate', {
      module,
      use_model_predictions: useModelPredictions,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}
