import { CheckCircle2, AlertTriangle, XCircle, ArrowRight, Lock } from 'lucide-react';

const STATUS_STYLES = {
  PASSED: {
    border: 'border-emerald-500/40 bg-emerald-500/5',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    icon: CheckCircle2,
    iconColor: 'text-emerald-400',
  },
  WARNING: {
    border: 'border-amber-500/40 bg-amber-500/5',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    icon: AlertTriangle,
    iconColor: 'text-amber-400',
  },
  BLOCKED: {
    border: 'border-rose-500/50 bg-rose-500/10',
    badge: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    icon: XCircle,
    iconColor: 'text-rose-400',
  },
};

export default function ProtocolFlow({ trace = [], cryptoAttestation = {} }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            GSMA SGP.22 Provisioning Trace (ES2+ → ES10b → ES9+ → AI Gate)
          </h3>
          <p className="text-xs text-slate-400">
            Mutual ECDSA {cryptoAttestation.curve || 'P-256'} • TxID:{' '}
            <span className="font-mono text-cyan-300">{cryptoAttestation.transaction_id || '—'}</span>
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 ${
              cryptoAttestation.dp_pki_verified
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            <Lock className="h-3 w-3" />
            SM-DP+ PKI: {cryptoAttestation.dp_pki_verified ? 'VERIFIED' : 'FAILED'}
          </span>
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 ${
              cryptoAttestation.euicc_pki_verified
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            <Lock className="h-3 w-3" />
            eUICC CI PKI: {cryptoAttestation.euicc_pki_verified ? 'VERIFIED' : 'FAILED'}
          </span>
        </div>
      </div>

      <div className="grid gap-2.5 md:grid-cols-2 lg:grid-cols-3">
        {trace.map((step) => {
          const style = STATUS_STYLES[step.status] || STATUS_STYLES.PASSED;
          const Icon = style.icon;
          return (
            <div key={step.step_number} className={`rounded-lg border p-3 ${style.border}`}>
              <div className="mb-1.5 flex items-center justify-between">
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-300">
                  {step.step_number}. {step.interface}
                </span>
                <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${style.badge}`}>
                  <Icon className={`h-3 w-3 ${style.iconColor}`} />
                  {step.status}
                </span>
              </div>

              <div className="mb-1 flex items-center gap-1 text-xs font-medium text-slate-200">
                <span>{step.actor_from}</span>
                <ArrowRight className="h-3 w-3 text-slate-500" />
                <span>{step.actor_to}</span>
              </div>
              <div className="mb-2 text-xs text-slate-300">{step.operation}</div>

              <div className="space-y-0.5 rounded bg-slate-950/70 p-2 font-mono text-[11px] text-slate-400">
                {Object.entries(step.payload_summary || {}).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-2 truncate">
                    <span className="text-slate-500">{k}:</span>
                    <span className="truncate text-slate-200">{String(v)}</span>
                  </div>
                ))}
                <div className="flex justify-between border-t border-slate-800/80 pt-1 text-[10px] text-slate-500">
                  <span>latency</span>
                  <span>{step.latency_ms} ms</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
