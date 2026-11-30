const API_BASE = import.meta.env.VITE_API_BASE || '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const errText = await res.text();
    try {
      const parsed = JSON.parse(errText);
      if (parsed?.detail) throw new Error(String(parsed.detail));
    } catch {
      // fall back to raw text
    }
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  metrics: () => request('/v1/metrics'),
  getScenarios: () => request('/v1/scenarios'),
  evaluate: (payload, signal) =>
    request('/v1/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    }),
  parseTcaHex: (rawHex) =>
    request('/v1/tca/parse-hex', {
      method: 'POST',
      body: JSON.stringify({ raw_hex: rawHex }),
    }),
  verifyDpiTrust: (tokenJwt, serviceName, minScore = 75) =>
    request('/v1/trust/verify', {
      method: 'POST',
      body: JSON.stringify({
        token_jwt: tokenJwt,
        service_name: serviceName,
        require_min_trust_score: minScore,
      }),
    }),
  copilotChat: (sessionId, question, previousInteractionId) =>
    request('/v1/copilot/chat', {
      method: 'POST',
      body: JSON.stringify({
        session_id: sessionId,
        question,
        previous_interaction_id: previousInteractionId || null,
      }),
    }),
};
