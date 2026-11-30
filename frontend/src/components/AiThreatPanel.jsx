import { useEffect, useState } from 'react';
import { Sparkles, ShieldAlert, Send, CheckCircle2, XCircle } from 'lucide-react';
import { api } from '../api/client';

export default function AiThreatPanel({ evaluation }) {
  const [question, setQuestion] = useState('');
  const [chatHistory, setChatHistory] = useState([]);
  const [interactionId, setInteractionId] = useState(evaluation?.interaction_id || null);
  const [loadingChat, setLoadingChat] = useState(false);

  useEffect(() => {
    setInteractionId(evaluation?.interaction_id || null);
    setChatHistory([]);
  }, [evaluation?.session_id, evaluation?.interaction_id]);

  if (!evaluation) return null;

  const { ai_verdict: ai, deterministic_checks: checks, composite_risk_score, deterministic_score } = evaluation;

  const scoreColor =
    composite_risk_score >= 65
      ? 'text-rose-400'
      : composite_risk_score >= 35
        ? 'text-amber-400'
        : 'text-emerald-400';

  const handleAsk = async (e) => {
    e.preventDefault();
    if (!question.trim() || loadingChat) return;
    const q = question.trim();
    setQuestion('');
    setChatHistory((prev) => [...prev, { role: 'analyst', text: q }]);
    setLoadingChat(true);
    try {
      const res = await api.copilotChat(evaluation.session_id, q, interactionId);
      setInteractionId(res.interaction_id || interactionId);
      setChatHistory((prev) => [
        ...prev,
        { role: 'copilot', text: res.answer, mode: res.engine_mode },
      ]);
    } catch (err) {
      setChatHistory((prev) => [...prev, { role: 'copilot', text: `Error: ${err.message}` }]);
    } finally {
      setLoadingChat(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-violet-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Hybrid AI & Deterministic Risk Gate
            </h3>
          </div>
          <span className="rounded-full border border-violet-500/30 bg-violet-500/10 px-2.5 py-0.5 font-mono text-[11px] text-violet-300">
            Engine: {ai.engine_mode} • {evaluation.ai_latency_ms} ms
          </span>
        </div>

        <div className="mb-4 grid gap-3 sm:grid-cols-3">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] text-slate-400">Composite Risk Score</div>
            <div className={`text-2xl font-bold ${scoreColor}`}>{composite_risk_score}/100</div>
            <div className="text-[11px] text-slate-500">
              Det: {deterministic_score} • AI: {ai.ai_risk_score}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] text-slate-400">Threat Classification</div>
            <div className="mt-0.5 text-sm font-semibold text-slate-100">{ai.threat_classification}</div>
            <div className="text-[11px] text-slate-500">
              Confidence: {Math.round((ai.confidence || 0) * 100)}%
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] text-slate-400">SM-DP+ BPP Gate</div>
            <div
              className={`mt-0.5 text-sm font-bold ${
                evaluation.bpp_released ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {evaluation.bpp_released ? 'BPP RELEASED TO eUICC' : 'QUARANTINED (BPP HELD)'}
            </div>
            <div className="text-[11px] text-slate-500">Session: {evaluation.session_id}</div>
          </div>
        </div>

        <div className="mb-4 rounded-lg border border-slate-800 bg-slate-950/80 p-3">
          <div className="mb-1 text-xs font-semibold text-violet-300">AI Executive Audit Summary</div>
          <p className="text-xs leading-relaxed text-slate-200">{ai.executive_summary}</p>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <div className="mb-2 text-xs font-semibold text-slate-200">
              Deterministic Spec & PKI Invariants
            </div>
            <div className="space-y-1.5">
              {checks.map((c) => (
                <div key={c.rule_id} className="flex items-start gap-2 text-xs">
                  {c.passed ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                  )}
                  <div>
                    <span className="font-mono text-[11px] text-cyan-300">{c.rule_id}</span>{' '}
                    <span className={c.passed ? 'text-slate-300' : 'font-medium text-rose-200'}>
                      {c.message}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-slate-200">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              AI Hypotheses & SOC Remediation
            </div>
            <ul className="mb-2 list-disc space-y-1 pl-4 text-xs text-slate-300">
              {(ai.attack_hypotheses || []).map((h, i) => (
                <li key={i}>{h}</li>
              ))}
            </ul>
            <div className="border-t border-slate-800 pt-2 text-[11px] font-semibold text-cyan-300">
              Recommended Actions:
            </div>
            <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-300">
              {(ai.remediation_steps || []).map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* Stateful SOC Copilot using Gemini Interactions API previous_interaction_id */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Interactive SOC Analyst Copilot (Stateful Interactions API)
          </h3>
          <span className="font-mono text-[11px] text-slate-400">
            {interactionId ? `chain: ${interactionId.slice(0, 14)}...` : 'session-grounded'}
          </span>
        </div>

        <div className="mb-3 flex flex-wrap gap-1.5">
          {[
            'Why was this verdict chosen?',
            'Which TCA v3.1 Profile Elements are risky?',
            'Draft a 2-line GSMA SOC incident note',
          ].map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => setQuestion(preset)}
              className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-[11px] text-slate-300 hover:border-violet-500/50 hover:text-violet-200"
            >
              {preset}
            </button>
          ))}
        </div>

        {chatHistory.length === 0 ? (
          <div className="mb-3 rounded-lg border border-dashed border-slate-800 bg-slate-950/40 p-3 text-center text-xs text-slate-400">
            No analyst questions yet. Click a preset prompt above or ask about EID telemetry, TCA v3.1 diffs, or GSMA remediation.
          </div>
        ) : (
          <div className="mb-3 max-h-48 space-y-2 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            {chatHistory.map((msg, idx) => (
              <div
                key={idx}
                className={`rounded-lg p-2 text-xs ${
                  msg.role === 'analyst'
                    ? 'ml-8 bg-cyan-950/40 text-cyan-100'
                    : 'mr-8 bg-slate-900 text-slate-200'
                }`}
              >
                <div className="mb-0.5 text-[10px] font-semibold uppercase text-slate-400">
                  {msg.role === 'analyst' ? 'SOC Analyst' : `eSIMGuard Copilot (${msg.mode || 'AI'})`}
                </div>
                <div className="whitespace-pre-wrap">{msg.text}</div>
              </div>
            ))}
          </div>
        )}

        <form onSubmit={handleAsk} className="flex gap-2">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask a follow-up about this provisioning session..."
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-violet-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loadingChat}
            className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-violet-500 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {loadingChat ? 'Thinking...' : 'Ask'}
          </button>
        </form>
      </div>
    </div>
  );
}
