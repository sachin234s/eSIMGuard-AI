import { useState } from 'react';
import { FileCode2, AlertTriangle, CheckCircle2, Terminal } from 'lucide-react';
import { api } from '../api/client';

export default function TcaInspector({ profile, baseline, affectedElements = [], deterministicChecks = [] }) {
  const [showHexDecoder, setShowHexDecoder] = useState(false);
  const [hexInput, setHexInput] = useState(profile?.raw_der_hex || '');
  const [decodedElements, setDecodedElements] = useState(null);
  const [hexError, setHexError] = useState('');

  if (!profile) return null;

  const affectedSet = new Set(affectedElements);
  deterministicChecks.forEach((chk) => {
    if (!chk.passed) {
      (chk.affected_pe_ids || []).forEach((id) => affectedSet.add(id));
    }
  });

  const baselineMap = new Map((baseline?.elements || []).map((pe) => [pe.pe_id, pe]));

  const handleDecodeHex = async () => {
    setHexError('');
    const targetHex = (hexInput.trim() || profile.raw_der_hex || '').replace(/\s+/g, '');
    if (!targetHex) {
      setHexError('Paste a non-empty ASN.1/DER TLV hex string.');
      return;
    }
    if (!/^[0-9a-fA-F]+$/.test(targetHex) || targetHex.length % 2 !== 0) {
      setHexError('Invalid hex: expected even-length hexadecimal characters (0-9, A-F).');
      return;
    }
    try {
      const res = await api.parseTcaHex(targetHex);
      setDecodedElements(res.elements);
    } catch (err) {
      setHexError(err.message);
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileCode2 className="h-4 w-4 text-cyan-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              TCA v{profile.tca_version} Interoperable Profile Package Inspector
            </h3>
            <p className="text-xs text-slate-400">
              Profile ID: <span className="font-mono text-slate-200">{profile.profile_id}</span> • Target:{' '}
              <span className="font-mono text-cyan-300">{profile.target_device_class}</span>
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            setShowHexDecoder(!showHexDecoder);
            if (!hexInput && profile.raw_der_hex) setHexInput(profile.raw_der_hex);
          }}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
        >
          <Terminal className="h-3.5 w-3.5" />
          {showHexDecoder ? 'Hide DER/TLV Decoder' : 'Inspect Raw ASN.1/DER Hex'}
        </button>
      </div>

      {showHexDecoder && (
        <div className="mb-4 rounded-lg border border-slate-800 bg-slate-950 p-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-medium text-slate-300">
              ASN.1 / DER TLV Stream (Tags A0=Header, A6=SecurityDomain, A8=USIM, A5=AKA, AE=Application)
            </span>
            <button
              type="button"
              onClick={handleDecodeHex}
              className="rounded bg-cyan-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              Decode TLV Bytes
            </button>
          </div>
          <textarea
            value={hexInput}
            onChange={(e) => setHexInput(e.target.value)}
            rows={3}
            className="w-full rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-cyan-200 focus:border-cyan-500 focus:outline-none"
            placeholder="Paste hex-encoded DER TLV stream..."
          />
          {hexError && <p className="mt-1 text-xs text-rose-400">{hexError}</p>}
          {decodedElements ? (
            <div className="mt-2 max-h-40 overflow-y-auto rounded border border-slate-800 bg-slate-900/70 p-2 font-mono text-[11px] text-emerald-300">
              {JSON.stringify(decodedElements, null, 2)}
            </div>
          ) : (
            <div className="mt-2 rounded border border-dashed border-slate-800 p-2 text-center text-[11px] text-slate-500">
              Click &quot;Decode TLV Bytes&quot; to parse raw DER Profile Elements.
            </div>
          )}
        </div>
      )}

      <div className="grid gap-2.5 md:grid-cols-2">
        {profile.elements.map((pe) => {
          const isFlagged = affectedSet.has(pe.pe_id);
          const basePe = baselineMap.get(pe.pe_id);
          const isMutated = basePe && JSON.stringify(basePe.fields) !== JSON.stringify(pe.fields);

          return (
            <div
              key={pe.pe_id}
              className={`rounded-lg border p-3 ${
                isFlagged || isMutated
                  ? 'border-rose-500/50 bg-rose-950/20'
                  : 'border-slate-800 bg-slate-950/60'
              }`}
            >
              <div className="mb-1.5 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
                    {pe.pe_id} · 0x{pe.tag_hex}
                  </span>
                  <span className="text-xs font-semibold text-slate-100">{pe.pe_type}</span>
                </div>
                {isFlagged || isMutated ? (
                  <span className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                    <AlertTriangle className="h-3 w-3" />
                    {isMutated ? 'MUTATED vs BASELINE' : 'FLAGGED'}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                    <CheckCircle2 className="h-3 w-3" />
                    CLEAN
                  </span>
                )}
              </div>

              <pre className="overflow-x-auto rounded bg-slate-900/90 p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(pe.fields, null, 2)}
              </pre>

              {isMutated && basePe && (
                <div className="mt-1.5 rounded border border-amber-500/30 bg-amber-950/20 p-1.5 font-mono text-[10px] text-amber-200">
                  Golden Baseline: {JSON.stringify(basePe.fields)}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
