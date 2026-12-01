import { useState } from 'react'
import { downloadFile, uploadFile } from '../../api/client'
import { SignatureResult } from '../../components/signature'
import { Alert, PageHeader, ProgressBar } from '../../components/ui'
import { useAuth } from '../../context/AuthContext'

export default function VerifyPdf() {
  const { user } = useAuth()
  const [file, setFile] = useState(null)
  const [progress, setProgress] = useState(null)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  const verify = async (e) => {
    e.preventDefault()
    setError('')
    setResult(null)
    setProgress(0)
    try {
      setResult(await uploadFile('/signatures/verify', { file }, setProgress))
    } catch (err) {
      setError(err.message)
    } finally {
      setProgress(null)
    }
  }

  return (
    <>
      <PageHeader
        title="Verify signed PDF"
        subtitle="Upload any PDF to check its embedded digital signatures. The file is only read in memory and is not stored."
      />
      <div className="grid gap-6 lg:grid-cols-3">
        <form onSubmit={verify} className="card h-fit space-y-3 p-5">
          <Alert>{error}</Alert>
          <input className="input" type="file" accept=".pdf,application/pdf" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setResult(null) }} />
          {progress != null && <ProgressBar value={progress} />}
          <button className="btn-primary btn-sm w-full" disabled={!file || progress != null}>
            {progress != null ? 'Verifying…' : 'Verify signatures'}
          </button>
          <div className="space-y-1 border-t border-slate-100 pt-3 text-xs text-slate-500">
            <p className="font-medium text-slate-700">What is checked</p>
            <ol className="list-decimal space-y-0.5 pl-4">
              <li>ByteRange covers the whole file except the signature hex</li>
              <li>SHA-256 of the covered bytes equals the signed digest</li>
              <li>RSA signature over the signed attributes</li>
              <li>Certificate issued by the Safe Report Root CA</li>
              <li>Certificate registered to a Safe Report user</li>
            </ol>
            <button type="button" className="pt-2 text-brand-700 hover:underline" onClick={() => downloadFile('/signing/ca.pem', 'safe-report-root-ca.pem').catch((e) => setError(e.message))}>
              Download Root CA certificate (for Adobe Reader)
            </button>
            {user.role === 'petugas' && <p className="pt-1">Signer names are masked for officers.</p>}
          </div>
        </form>
        <section className="card p-5 lg:col-span-2">
          <h2 className="mb-2 font-semibold">Result</h2>
          {!result ? (
            <p className="text-sm text-slate-500">Choose a PDF and run the verification.</p>
          ) : (
            <>
              <Alert kind={result.all_valid ? 'success' : result.signature_count ? 'error' : 'info'}>
                {result.all_valid
                  ? `All ${result.signature_count} signature(s) are valid and the document has not been changed since signing.`
                  : result.signature_count
                    ? 'At least one signature is not valid. See the failed checks below.'
                    : 'This PDF does not contain a digital signature.'}
              </Alert>
              <SignatureResult result={result} />
            </>
          )}
        </section>
      </div>
    </>
  )
}
