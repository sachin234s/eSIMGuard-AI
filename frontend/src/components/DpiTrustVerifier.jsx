import { useState } from 'react';
import { KeyRound, ShieldCheck, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';

export default function DpiTrustVerifier({ credential, bppReleased }) {
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifying, setVerifying] = useState(false);

  const handleVerify = async () => {
    if (!credential?.token_jwt) return;
    setVerifying(true);
    try {
      const res = await api.verifyDpiTrust(
        credential.token_jwt,
        'Sovereign DPI / DigiLocker Cloud Rail',
        75,
      );
      setVerifyResult(res);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-emerald-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Downstream Sovereign DPI Hardware Trust Consumer
            </h3>
            <p className="text-xs text-slate-400">
              Replaces vulnerable SMS OTPs with ES256 eUICC-attested Trust Credentials
            </p>
          </div>
        </div>
      </div>

      {!bppReleased || !credential ? (
        <div className="flex items-center gap-3 rounded-lg border border-rose-500/40 bg-rose-950/25 p-3 text-xs text-rose-200">
          <ShieldAlert className="h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <div className="font-semibold">No Hardware Trust Token Issued</div>
            <div className="text-rose-300/80">
              Because eSIMGuard quarantined this session before BoundProfilePackage release, downstream DPI
              services automatically reject SIM-swap / rogue-profile impersonation attempts.
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="grid gap-2 rounded-lg border border-emerald-500/30 bg-slate-950/70 p-3 text-xs sm:grid-cols-2">
            <div>
              <span className="text-slate-500">Assurance Level:</span>{' '}
              <span className="font-mono font-semibold text-emerald-300">{credential.assurance_level}</span>
            </div>
            <div>
              <span className="text-slate-500">Trust Score:</span>{' '}
              <span className="font-mono font-semibold text-emerald-300">{credential.trust_score}/100</span>
            </div>
            <div className="truncate">
              <span className="text-slate-500">EID SHA-256:</span>{' '}
              <span className="font-mono text-slate-200">{credential.eid_hash.slice(0, 24)}...</span>
            </div>
            <div className="truncate">
              <span className="text-slate-500">TCA Profile Digest:</span>{' '}
              <span className="font-mono text-slate-200">
                {credential.profile_digest_sha256.slice(0, 24)}...
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-slate-400 break-all">
            {credential.token_jwt}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleVerify}
              disabled={verifying}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              {verifying ? 'Verifying ES256 Signature...' : 'Verify Token on Sovereign DPI Service'}
            </button>
            {verifyResult && (
              <div
                className={`rounded-lg border px-3 py-1.5 text-xs ${
                  verifyResult.accepted
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                    : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                }`}
              >
                {verifyResult.reason}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
