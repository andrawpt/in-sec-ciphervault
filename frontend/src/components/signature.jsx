import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, downloadFile } from '../api/client'
import { formatBytes, formatDate } from '../lib/format'

const STATUS_TEXT = {
  valid: { text: 'Valid signature', cls: 'bg-emerald-50 text-emerald-700 ring-emerald-200' },
  modified_after_signing: { text: 'Modified after signing', cls: 'bg-amber-50 text-amber-800 ring-amber-200' },
  untrusted: { text: 'Untrusted signer', cls: 'bg-amber-50 text-amber-800 ring-amber-200' },
  invalid: { text: 'Invalid signature', cls: 'bg-red-50 text-red-700 ring-red-200' },
}

export function SignatureBadge({ signature }) {
  if (!signature?.signed) return null
  const bad = signature.last_verify_ok === false
  return (
    <span
      title={signature.last_verified_at ? `Last verified ${formatDate(signature.last_verified_at)}` : undefined}
      className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${bad ? 'bg-red-50 text-red-700 ring-red-200' : 'bg-indigo-50 text-indigo-700 ring-indigo-200'}`}
    >
      <PenIcon /> {bad ? 'Signature broken' : 'Digitally signed'}
    </span>
  )
}

function PenIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-3.5 w-3.5" aria-hidden="true">
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" />
    </svg>
  )
}

function Mark({ ok }) {
  if (ok === null || ok === undefined) return <span className="text-slate-400">–</span>
  return ok ? <span className="text-emerald-700">✓</span> : <span className="text-red-700">✗</span>
}

export function SignatureResult({ result }) {
  if (!result) return null
  if (result.signature_count === 0) {
    return <div className="mt-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-600">No digital signature found in this PDF.</div>
  }
  return (
    <div className="mt-2 space-y-3">
      {result.ok !== undefined && (
        <p className="text-xs text-slate-500">
          Stored copy hash {result.stored_hash_match ? 'matches' : 'does NOT match'} the signing record · original bytes{' '}
          {result.original_preserved ? 'preserved as prefix (incremental update)' : 'NOT preserved'}.
        </p>
      )}
      {result.signatures.map((s, i) => {
        const st = STATUS_TEXT[s.status] ?? STATUS_TEXT.invalid
        return (
          <div key={i} className="overflow-hidden rounded-lg border border-slate-200 bg-slate-50">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-3 py-2 text-xs">
              <span className="font-medium text-slate-700">
                Signature {i + 1}
                {s.signer?.name ? ` · ${s.signer.name}` : ''}
                {s.signing_time ? ` · ${formatDate(s.signing_time)}` : ''}
              </span>
              <span className={`rounded-full px-2 py-0.5 font-medium ring-1 ring-inset ${st.cls}`}>{st.text}</span>
            </div>
            <table className="w-full text-xs">
              <tbody>
                {s.checks.map((c) => (
                  <tr key={c.id} className="border-t border-slate-200 first:border-t-0">
                    <td className="w-6 px-3 py-1.5 text-center"><Mark ok={c.ok} /></td>
                    <td className="px-2 py-1.5 text-slate-700">{c.label}</td>
                    <td className="px-3 py-1.5 font-mono text-[11px] break-all text-slate-500">{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {s.signer && (
              <p className="border-t border-slate-200 px-3 py-2 font-mono text-[11px] break-all text-slate-500">
                cert serial {s.signer.serial} · SHA-256 {s.signer.fingerprint_sha256?.slice(0, 32)}… · issuer {s.signer.issuer}
              </p>
            )}
          </div>
        )
      })}
      <p className="font-mono text-[11px] break-all text-slate-400">
        file {formatBytes(result.file_size)} · sha256 {result.file_sha256}
      </p>
    </div>
  )
}

export function OwnerSignaturePanel({ attachment, hasKey, closed, onChanged, onError }) {
  const sig = attachment.signature
  const [busy, setBusy] = useState('')
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('I am the author of this document')
  const [result, setResult] = useState(null)
  if (!sig?.signable && !sig?.signed) return null

  const run = async (key, fn) => {
    setBusy(key)
    onError('')
    try {
      await fn()
    } catch (e) {
      onError(e.message)
    } finally {
      setBusy('')
    }
  }

  return (
    <div className="mt-2 rounded-lg border border-indigo-100 bg-indigo-50/40 p-3">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium text-slate-700">Digital signature</span>
        {sig.signed ? <SignatureBadge signature={sig} /> : <span className="text-slate-500">not signed</span>}
        <span className="ml-auto flex flex-wrap gap-2">
          {!sig.signed && (
            hasKey ? (
              <button className="btn-primary btn-sm" disabled={closed} onClick={() => setOpen((v) => !v)}>Sign PDF</button>
            ) : (
              <span className="text-slate-500">Generate a signing key on <Link className="text-brand-700 underline" to="/pelapor/profil">My Data</Link> first.</span>
            )
          )}
          {sig.signed && (
            <>
              <button className="btn-secondary btn-sm" disabled={busy === 'v'}
                onClick={() => run('v', async () => { setResult(await api.get(`/attachments/${attachment.id}/signature/verify`)); onChanged() })}>
                {busy === 'v' ? 'Verifying…' : 'Verify signature'}
              </button>
              <button className="btn-primary btn-sm" disabled={busy === 'd'}
                onClick={() => run('d', () => downloadFile(`/attachments/${attachment.id}/signed`, 'signed.pdf'))}>
                {busy === 'd' ? 'Decrypting…' : 'Download signed'}
              </button>
            </>
          )}
        </span>
      </div>
      {open && !sig.signed && (
        <form
          className="mt-2 space-y-2"
          onSubmit={(e) => {
            e.preventDefault()
            run('s', async () => {
              const r = await api.post(`/attachments/${attachment.id}/sign`, { reason })
              setResult({ ...r.verification, ok: true, stored_hash_match: true, original_preserved: true })
              setOpen(false)
              onChanged()
            })
          }}
        >
          <label className="label text-xs">Reason (embedded in the PDF signature)</label>
          <input className="input" maxLength={200} minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} />
          <p className="text-xs text-slate-500">
            The PDF is signed with your private RSA key via an incremental update: the original bytes are untouched and a
            CMS signature is embedded. Your name from the certificate will be visible in the signed PDF.
          </p>
          <button className="btn-primary btn-sm" disabled={busy === 's' || reason.trim().length < 3}>
            {busy === 's' ? 'Signing…' : 'Sign with my private key'}
          </button>
        </form>
      )}
      {sig.signed && (
        <p className="mt-1 text-xs text-slate-500">
          Signed {formatDate(sig.signed_at)} · signed copy {formatBytes(sig.signed_size)} (stored encrypted with AES/DES/RC4)
        </p>
      )}
      <SignatureResult result={result} />
    </div>
  )
}
