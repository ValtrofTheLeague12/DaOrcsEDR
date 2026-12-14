import { useState, type ReactNode } from 'react'
import { Button } from '@heroui/react/button'
import Icon, { type IconName } from './Icon'
import CopyButton from './CopyButton'
import { api } from '../api'
import { ago, bytes } from '../lib/format'
import type {
  EdrConfirmation, EdrEmulation, EdrFileChecks, EdrFindings, EdrOpinion, EdrRun, EdrSample, EdrScore, EdrSnapshot, EdrThreat, EdrThreatIntel,
} from '../types'

// ---------------------------------------------------------------------------
// One received file: the evidence, where each piece came from, and the answer.
//
// Each source of evidence is one line that carries its own action, so "no
// sandbox result" and "run the sandbox" are the same place on the page.
// ---------------------------------------------------------------------------

export type Tone = 'success' | 'warning' | 'danger' | 'accent' | 'default'
export type Act = (failed: string, call: () => Promise<unknown>, done: string) => Promise<boolean>

const RUN_STATE: Record<string, { label: string; tone: Tone }> = {
  complete: { label: 'Finished', tone: 'success' },
  awaiting_approval: { label: 'Static only', tone: 'default' },
  running: { label: 'Running', tone: 'accent' },
  failed: { label: 'Failed', tone: 'danger' },
  interrupted: { label: 'Stopped early', tone: 'warning' },
}

const FILE_LABEL: Record<string, string> = {
  'network_report.html': 'Network report',
  'process_tree.html': 'Process tree',
  'dropped_files.json': 'Programs left behind',
  'scores.json': 'Scores',
  'recording.webm': 'Video',
}
const FILE_ORDER = Object.keys(FILE_LABEL)
const HIDDEN = new Set(['report.html', 'process_tree.json', 'network_report.json'])
const PICTURE = /\.(?:png|jpg)$/       // the report shows them

const fileUrl = (run: string, name: string) =>
  `/api/edr/runs/${encodeURIComponent(run)}/${encodeURIComponent(name)}`

const sentence = (text: string | null) =>
  (text ? text[0].toUpperCase() + text.slice(1).replace(/_/g, ' ') : '')

function staticTone(score: EdrScore): Tone {
  if (score.label === 'malicious') return 'danger'
  if (score.label === 'inconclusive') return 'warning'
  return score.label === 'benign' ? 'success' : 'default'
}

const numberTone = (score: number | null): Tone =>
  score === null ? 'default' : score >= 60 ? 'danger' : score >= 25 ? 'warning' : 'success'

export function StateTag({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`edr-tag edr-tone-${tone}`}>{children}</span>
}

/** Puts one analysis on the CTI server, where other people with a login can read it. */
function Share({ run, data, act, pending }: { run: EdrRun; data: EdrSnapshot; act: Act; pending: boolean }) {
  const [asking, setAsking] = useState(false)
  const onServer = data.cti_server?.runs ?? {}
  const there = run.id in onServer
  const page = onServer[run.id]
  const set = async (on: boolean) => {
    const ok = await act(
      on ? 'It was not added to the CTI server' : 'It is still on the CTI server',
      () => api.edrShare(run.id, on),
      on ? 'Added to the CTI server' : 'Taken off the CTI server')
    if (ok) setAsking(false)
  }
  if (there) {
    return (
      <p className="edr-share">
        {page ? <a href={page} target="_blank" rel="noreferrer">On the CTI server</a> : 'On the CTI server'}
        <button type="button" className="edr-link" disabled={pending} onClick={() => void set(false)}>Remove</button>
      </p>
    )
  }
  if (!data.cti_server || (run.status !== 'complete' && run.status !== 'awaiting_approval')) return null
  return (
    <div className="edr-share">
      <button type="button" className="edr-link" aria-expanded={asking} onClick={() => setAsking(!asking)}>
        Add to CTI server…
      </button>
      {asking && (
        <div className="edr-form">
          <p>
            Everyone who can sign in there sees the report, video and network capture, including
            the name of this PC. The program itself is not added.
          </p>
          <div className="flex gap-2">
            <Button size="sm" variant="primary" isDisabled={pending} onPress={() => void set(true)}>
              {pending ? 'Adding…' : 'Add it'}
            </Button>
            <Button size="sm" variant="ghost" onPress={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      )}
    </div>
  )
}

export function RunRow({ run, named = false, data, act, pending }: {
  run: EdrRun
  named?: boolean
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  const state = RUN_STATE[run.status] ?? { label: run.status, tone: 'default' as Tone }
  const rank = (name: string) => (FILE_ORDER.includes(name) ? FILE_ORDER.indexOf(name) : 99)
  const files = run.files.filter((f) => !HIDDEN.has(f) && !PICTURE.test(f)).sort((a, b) => rank(a) - rank(b))
  const when = run.started_at ? Date.parse(run.started_at) / 1000 : run.modified_at
  const { static: still, dynamic } = run.scores
  const shots = run.files.filter((f) => f.startsWith('screen_'))
  const shot = shots[Math.floor(shots.length / 2)] ?? run.files.find((f) => f === 'host_after.png')
  return (
    <li className="edr-run">
      {shot && (
        <a className="edr-shot" href={fileUrl(run.id, shot)} target="_blank" rel="noreferrer">
          <img src={fileUrl(run.id, shot)} alt="Sandbox screen during the run" loading="lazy" />
        </a>
      )}
      <div className="min-w-0 flex-1">
        <p className="edr-run-title">
          <b>{named ? run.file_name : run.dynamic ? 'Sandbox run' : 'Static analysis'}</b>
          <StateTag tone={state.tone}>{state.label}</StateTag>
          <span>{ago(when)}</span>
        </p>
        <p className="edr-run-scores">
          Static {still.score === null ? 'not scored' : `${still.score}/100`}
          {run.dynamic && <>, sandbox {dynamic.score === null ? 'not scored' : `${dynamic.score}/100`}</>}
          {run.internet !== null && `, ${run.internet ? 'with' : 'no'} internet`}
        </p>
        {run.error && <p className="edr-run-error">{run.error}</p>}
        {files.length > 0 && (
          <p className="edr-files">
            {files.map((name) => (
              <a key={name} href={fileUrl(run.id, name)} target="_blank" rel="noreferrer">
                {FILE_LABEL[name] ?? (name.endsWith('.pcap')
                  ? `Packets ${name.match(/nic\d+/)?.[0] ?? ''}`.trim() : name)}
              </a>
            ))}
          </p>
        )}
        <Share run={run} data={data} act={act} pending={pending} />
      </div>
      {run.report && (
        <a className="edr-report-link" href={fileUrl(run.id, 'report.html')} target="_blank" rel="noreferrer">
          <Icon name="file-text" size={14} />
          Open report
        </a>
      )}
    </li>
  )
}

function Evidence({ icon, source, result, detail, tone, score = null, children }: {
  icon: IconName
  source: string
  result: string
  detail: string | null
  tone: Tone
  score?: number | null
  children?: ReactNode
}) {
  return (
    <li className={`edr-evidence edr-tone-${tone}`}>
      <span className="edr-evidence-icon"><Icon name={icon} size={17} /></span>
      <div className="min-w-0">
        <p className="edr-evidence-source">{source}</p>
        <p className="edr-evidence-result">
          {result}
          {score !== null && (
            <span className="edr-meter" aria-hidden="true"><i style={{ width: `${score}%` }} /></span>
          )}
        </p>
        {detail && <p className="edr-evidence-detail">{detail}</p>}
      </div>
      {children && <div className="flex gap-2">{children}</div>}
    </li>
  )
}

export const OUTCOME: Record<EdrConfirmation['outcome'], { label: string; tone: Tone }> = {
  waiting: { label: 'No answer yet', tone: 'accent' },
  quarantined: { label: 'Blocked, file in quarantine', tone: 'success' },
  restored: { label: 'File put back', tone: 'success' },
  not_present: { label: 'File not on this PC', tone: 'default' },
  failed: { label: 'Failed', tone: 'danger' },
}

/** Where a verdict stands. Only an agent's answer counts; "sent" does not. */
export function verdictState(sample: EdrSample): { title: string; tag: string; tone: Tone } | null {
  if (!sample.verdict) return null
  const block = sample.verdict.verdict === 'malicious'
  const all = sample.confirmations
  const failed = all.filter((c) => c.outcome === 'failed')
  const answered = all.filter((c) => c.outcome !== 'waiting')
  const word = block ? 'Blocked' : 'Released'
  if (failed.length > 0) {
    return {
      title: `${block ? 'Block' : 'Release'} failed on ${failed.map((c) => c.host ?? 'a PC').join(', ')}`,
      tag: `${block ? 'Block' : 'Release'} failed`, tone: 'danger',
    }
  }
  if (answered.length === 0) {
    return { title: `${block ? 'Block' : 'Release'} sent, not confirmed`, tag: `${block ? 'Block' : 'Release'} sent`, tone: 'warning' }
  }
  const every = all.length === 1 ? all[0].host ?? '1 PC' : all.length === 2 ? 'both PCs' : `all ${all.length} PCs`
  return {
    title: `${word} on ${answered.length === all.length ? every : `${answered.length} of ${all.length} PCs`}`,
    tag: block ? 'Blocked' : 'Safe', tone: block ? 'danger' : 'success',
  }
}

function Names({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null
  return (
    <div>
      <dt>{title}</dt>
      {items.map((item) => <dd key={item}>{item}</dd>)}
    </div>
  )
}

function Findings({ found }: { found: EdrFindings }) {
  const { capa, yara, network } = found
  return (
    <li className="edr-findings">
      <dl>
        <Names title="The code can" items={capa.capabilities.map((c) => c.name)} />
        <Names title="Matched rules" items={yara.matches.map((m) => (m.tags ? `${m.name} (${m.tags})` : m.name))} />
        <Names title="Known attack techniques" items={capa.attack} />
        <Names title="Windows functions" items={found.apis.map((a) => `${a.kind}: ${a.functions.join(', ')}`)} />
        <Names title="Addresses in the file" items={[...network.urls, ...network.domains, ...network.ips]} />
      </dl>
      {capa.packed && <p>The file is packed, so most of its code could not be read.</p>}
      {capa.error && <p>What the code can do was not checked: {capa.error}</p>}
      <p>Honest programs match many of these too.</p>
    </li>
  )
}

const OPINION: Record<EdrOpinion, { label: string; tone: Tone }> = {
  malicious: { label: 'Known malware', tone: 'danger' },
  suspicious: { label: 'Some services warn about it', tone: 'warning' },
  benign: { label: 'Known, nobody warns about it', tone: 'success' },
  unknown: { label: 'Nobody knows this file', tone: 'default' },
}

function Intel({ intel }: { intel: EdrThreatIntel }) {
  const answers = intel.answers ?? []
  return (
    <li className="edr-findings">
      <ul className="edr-opinions">
        {answers.map((a) => (
          <li key={a.service}>
            <b>{a.service}</b>
            <StateTag tone={OPINION[a.verdict].tone}>{a.verdict === 'unknown' ? 'No opinion' : sentence(a.verdict)}</StateTag>
            <span>{a.summary}</span>
            {a.link && <a href={a.link} target="_blank" rel="noreferrer">Open</a>}
          </li>
        ))}
        {(intel.no_record?.length ?? 0) > 0 && <li>No record: {intel.no_record!.join(', ')}</li>}
        {(intel.no_answer?.length ?? 0) > 0 && <li>Did not answer: {intel.no_answer!.join(', ')}</li>}
      </ul>
    </li>
  )
}

/** The kinds that do something when opened; the sandbox can say nothing about the others. */
export const RUNS = new Set(['script', 'shortcut', 'installer'])

const LEVEL: Record<EdrThreat['level'], Tone> = {
  malicious: 'danger', suspicious: 'warning', quiet: 'success', unchecked: 'default', unknown: 'default',
}

function Threat({ threat }: { threat: EdrThreat }) {
  return (
    <section className={`edr-threat edr-tone-${LEVEL[threat.level]}`} aria-label="Threat level">
      <p><b>{threat.label}</b>{threat.score !== null && <span>{threat.score}/100</span>}</p>
      <div className="edr-scale" aria-hidden="true">
        {threat.score !== null && <i style={{ left: `${Math.min(99, Math.max(1, threat.score))}%` }} />}
      </div>
      {threat.missing.length > 0 && <p className="edr-threat-missing">Not checked: {threat.missing.join('. ')}</p>}
    </section>
  )
}

function FileChecks({ found }: { found: EdrFileChecks }) {
  return (
    <li className="edr-findings">
      <dl>
        <Names title="Found" items={found.findings.map((f) => (f.evidence ? `${f.description}: ${f.evidence}` : f.description))} />
        <Names title="Details" items={found.details.map(([name, value]) => `${name}: ${value}`)} />
        <Names title="Files inside" items={(found.contents ?? []).slice(0, 100).map((c) => c.name)} />
        <Names title="Addresses inside" items={found.addresses ?? []} />
      </dl>
    </li>
  )
}

function Emulated({ found }: { found: EdrEmulation }) {
  return (
    <li className="edr-findings">
      <dl>
        <Names title="Windows functions called" items={(found.functions ?? []).map((f) => `${f.name} (${f.count})`)} />
        <Names title="Addresses in its memory" items={found.addresses ?? []} />
      </dl>
      <p>Ended because {found.end}.</p>
    </li>
  )
}

function findingsSummary(found: EdrFindings): string {
  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
  const addresses = found.network.urls.length + found.network.domains.length + found.network.ips.length
  const parts = [
    found.capa.checked && count(found.capa.capabilities.length, 'capability', 'capabilities'),
    found.yara.checked && count(found.yara.matches.length, 'rule match', 'rule matches'),
    addresses > 0 && count(addresses, 'address', 'addresses'),
  ].filter(Boolean)
  return parts.join(', ') || 'Nothing notable'
}

export default function EdrFile({ sample, data, act, pending }: {
  sample: EdrSample
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  const [form, setForm] = useState<null | 'sandbox' | 'malicious' | 'benign' | 'trust'>(null)
  const [details, setDetails] = useState(false)
  const [opinions, setOpinions] = useState(false)
  const [steps, setSteps] = useState(false)
  const [seconds, setSeconds] = useState(String(data.defaults.seconds))
  const [internet, setInternet] = useState(data.defaults.internet)
  const [reason, setReason] = useState('')

  const runs = data.runs.filter((r) => sample.runs.includes(r.id))
  const still = runs.find((r) => r.scores.static.score !== null || r.scores.static.reason)?.scores.static
  const dynamic = (runs.find((r) => r.scores.dynamic.score !== null)
    ?? runs.find((r) => r.dynamic && r.status !== 'running'))?.scores.dynamic
  const signature = runs.find((r) => r.scores.static.signature)?.scores.static.signature ?? null
  const analysing = data.job?.state === 'running' && data.job.sha256 === sample.sha256
  const busy = pending || data.busy || data.job?.state === 'running'
  const { free_mb: free, needed_mb: needed } = data.memory
  const short = free !== null && needed !== null && free < needed
  const wanted = Number(seconds)
  const secondsOk = Number.isInteger(wanted) && wanted >= 10 && wanted <= 3600
  const toggle = (name: typeof form) => setForm(form === name ? null : name)
  const decided = sample.verdict?.verdict
  const state = verdictState(sample)
  const alone = sample.auto?.state === 'running'
  const intel = sample.threat_intel
  const checks = sample.file_checks
  const { emulation } = sample
  const hosts = [...new Set(sample.machines.map((m) => m.host ?? 'an unknown endpoint'))]
  const publishers = data.auto.trusted_publishers ?? []
  const signer = signature?.valid ? signature.signer : null
  const trusted = signer !== null
    && publishers.some((name) => name.toLowerCase() === signer.toLowerCase())

  const analyse = async (sandbox: boolean) => {
    const ok = await act(
      'The analysis did not start',
      () => api.edrAnalyse({
        sha256: sample.sha256, dynamic: sandbox, ...(sandbox ? { internet, seconds: wanted } : {}),
      }),
      sandbox ? 'Sandbox run started' : 'Static analysis started',
    )
    if (ok) setForm(null)
  }

  const decide = async (verdict: 'malicious' | 'benign') => {
    const ok = await act(
      'The verdict was not sent',
      () => api.edrVerdict(sample.sha256, verdict, reason.trim()),
      verdict === 'malicious' ? 'Block sent to every endpoint' : 'Release sent to every endpoint',
    )
    if (ok) {
      setForm(null)
      setReason('')
    }
  }

  const trust = async () => {
    const ok = await act(
      'The publisher was not added',
      () => api.saveEdrSettings({ trusted_publishers: [...publishers, signer], release_trusted: true }),
      `${signer} is trusted from now on`,
    )
    if (ok) setForm(null)
  }

  return (
    <article className="edr-file">
      <header className="edr-file-head">
        <h2>{sample.file_name ?? 'Unnamed file'}</h2>
        <p>
          {bytes(sample.file_size)}, {hosts[0] === 'added by hand' ? '' : 'from '}{hosts[0] ?? 'an unknown endpoint'}, {ago(sample.received_at)}
        </p>
        {hosts.length > 1 && <p>Also on {hosts.slice(1).join(', ')}</p>}
        <div className="edr-hash">
          <span title={sample.sha256}>{sample.sha256}</span>
          <CopyButton text={sample.sha256}>Copy SHA-256</CopyButton>
        </div>
      </header>

      {sample.threat && <Threat threat={sample.threat} />}

      <ul className="edr-evidence-list">
        {(!checks || signature) && <Evidence
          icon="clamd" source="Publisher" tone={signature?.valid ? 'success' : 'default'}
          result={!signature ? 'Not checked yet'
            : signature.valid ? signature.signer ?? 'Signed'
              : signature.status === 'NotSigned' ? 'Not signed' : 'Signature not trusted'}
          detail={!signature || signature.status === 'NotSigned' ? null
            : signature.valid ? 'Signature verified by Windows' : signature.status}
        >
          {signer && (trusted ? (
            <StateTag tone={data.auto.release_trusted ? 'success' : 'default'}>
              {data.auto.release_trusted ? 'Trusted' : 'Trusted, but automatic release is off'}
            </StateTag>
          ) : (
            <Button
              size="sm" variant="secondary" isDisabled={pending || !data.verdicts_enabled}
              onPress={() => toggle('trust')} aria-expanded={form === 'trust'}
            >
              Trust…
            </Button>
          ))}
        </Evidence>}
        {form === 'trust' && signer && (
          <li className="edr-form">
            <p>
              New files signed by <b>{signer}</b> are released automatically, unless a check calls
              them malicious.
            </p>
            {publishers.length > 0 && !data.auto.release_trusted && (
              <p className="edr-form-warning">
                Automatic release is off now. This switches it on, also for {publishers.join(', ')}.
              </p>
            )}
            <div className="flex gap-2">
              <Button size="sm" variant="primary" isDisabled={pending} onPress={() => void trust()}>
                Trust this publisher
              </Button>
              <Button size="sm" variant="ghost" onPress={() => setForm(null)}>Cancel</Button>
            </div>
          </li>
        )}
        <Evidence
          icon={checks ? 'file-text' : 'model'} source={checks ? `${checks.label} checks` : 'Static model'} score={still?.score ?? null}
          tone={still ? staticTone(still) : 'default'}
          result={alone ? 'Analysing' : !still ? 'Not analysed yet' : still.score === null ? 'No score'
            : `${sentence(still.label)}, ${still.score}/100`}
          detail={alone ? null
            : checks ? checks.findings.map((f) => f.description).join('. ') || null
              : still ? sentence(still.reason)
                : sample.auto?.state === 'failed'
                  ? `The automatic analysis failed: ${sample.auto.error ?? 'see the receiver window'}` : null}
        >
          {checks && (
            <Button size="sm" variant="secondary" onPress={() => setDetails(!details)} aria-expanded={details}>
              {details ? 'Hide' : 'Show'}
            </Button>
          )}
          <Button size="sm" variant="secondary" isDisabled={busy || alone} onPress={() => void analyse(false)}>
            {alone || (analysing && !data.job?.dynamic) ? 'Analysing…' : still ? 'Analyse again' : 'Analyse'}
          </Button>
        </Evidence>
        {checks && details && <FileChecks found={checks} />}
        <Evidence
          icon="search" source="Threat intelligence"
          tone={intel?.verdict ? OPINION[intel.verdict].tone : 'default'}
          result={intel?.verdict
            ? `${OPINION[intel.verdict].label}${intel.families?.length ? `: ${intel.families.join(', ')}` : ''}`
            : intel ? 'No answer' : 'Not asked yet'}
          detail={intel?.status === 'failed' ? intel.error
            : intel ? `${(intel.answers?.length ?? 0) + (intel.no_record?.length ?? 0)} services answered`
              : data.threat_intel_enabled ? null : 'Switched off in Settings'}
        >
          {intel?.status === 'complete' && (
            <Button size="sm" variant="secondary" onPress={() => setOpinions(!opinions)} aria-expanded={opinions}>
              {opinions ? 'Hide' : 'Show'}
            </Button>
          )}
        </Evidence>
        {intel?.status === 'complete' && opinions && <Intel intel={intel} />}
        {sample.findings && (
          <Evidence
            icon="code" source="Inside the code" tone="default" result={findingsSummary(sample.findings)}
            detail={null}
          >
            <Button size="sm" variant="secondary" onPress={() => setDetails(!details)} aria-expanded={details}>
              {details ? 'Hide' : 'Show'}
            </Button>
          </Evidence>
        )}
        {sample.findings && details && <Findings found={sample.findings} />}
        {emulation && (
          <Evidence
            icon="qiling" source="Emulation" tone="default"
            result={emulation.status === 'complete' ? `${emulation.calls} Windows calls followed` : 'Not done'}
            detail={emulation.status === 'complete'
              ? emulation.memory_images ? `${emulation.memory_images} unpacked in memory` : null
              : emulation.error ?? null}
          >
            {emulation.status === 'complete' && (
              <Button size="sm" variant="secondary" onPress={() => setSteps(!steps)} aria-expanded={steps}>
                {steps ? 'Hide' : 'Show'}
              </Button>
            )}
          </Evidence>
        )}
        {emulation?.status === 'complete' && steps && <Emulated found={emulation} />}
        {(!checks || dynamic || RUNS.has(checks.kind)) && <Evidence
          icon="vm" source="Sandbox" score={dynamic?.score ?? null}
          tone={numberTone(dynamic?.score ?? null)}
          result={!dynamic ? 'Never run' : dynamic.score === null ? 'No score'
            : `${sentence(dynamic.label)}, ${dynamic.score}/100`}
          detail={data.sandbox.missing ? `The sandbox cannot be used: ${data.sandbox.missing}.` : dynamic ? sentence(dynamic.reason) : null}
        >
          <Button
            size="sm" variant={dynamic ? 'secondary' : 'primary'} isDisabled={busy || data.sandbox.missing !== null}
            onPress={() => toggle('sandbox')} aria-expanded={form === 'sandbox'}
          >
            {analysing && data.job?.dynamic ? 'Running…' : dynamic ? 'Run again…' : 'Run…'}
          </Button>
        </Evidence>}
        {form === 'sandbox' && (
          <li className="edr-form">
            <p>
              Runs the file in the VM <b>{data.sandbox.name}</b>, which is reset before and
              after{data.sandbox.running ? '. Anything open in it now is lost' : ''}.
            </p>
            {short && (
              <p className="edr-form-warning">
                Memory is low.{' '}
                {data.sandbox.running ? 'Resetting the sandbox frees some, so this may still work. ' : ''}
                {data.other_vms.length > 0
                  ? `If it fails, pause ${data.other_vms.join(' and ')} in VirtualBox and try again.`
                  : 'If it fails, close other programs and try again.'}
              </p>
            )}
            <div className="edr-form-fields">
              <label>
                <span>Watch time (seconds)</span>
                <input
                  className="field" inputMode="numeric" value={seconds} aria-invalid={!secondsOk}
                  onChange={(e) => setSeconds(e.currentTarget.value.replace(/\D/g, '').slice(0, 4))}
                />
              </label>
              <label className="edr-form-switch">
                <span>Internet access</span>
                <button
                  type="button" role="switch" aria-checked={internet} className="edr-switch"
                  aria-label="Internet access" onClick={() => setInternet(!internet)}
                >
                  <span aria-hidden="true" />
                </button>
              </label>
            </div>
            {!secondsOk && <p className="edr-setting-problem">Use 10 to 3600 seconds.</p>}
            {internet && (
              <p className="edr-form-warning">
                Malware could reach its operators or attack others from your connection.
              </p>
            )}
            <div className="flex gap-2">
              <Button size="sm" variant="primary" isDisabled={busy || !secondsOk} onPress={() => void analyse(true)}>
                Run it now
              </Button>
              <Button size="sm" variant="ghost" onPress={() => setForm(null)}>Cancel</Button>
            </div>
          </li>
        )}
        {sample.risk_score !== null && <Evidence
          icon="machine" source="Endpoint agent" score={sample.risk_score}
          tone={numberTone(sample.risk_score)}
          result={`Risk ${sample.risk_score}/100`}
          detail={sentence(sample.reasons.join(', '))
            || null}
        />}
      </ul>

      <section className={`edr-decision${decided ? ` is-${decided}` : ''}`}>
        <div className="min-w-0 flex-1">
          <h3>
            {state?.title ?? 'Your decision'}
          </h3>
          <p>
            {sample.verdict?.by === 'automatic' && !sample.verdict.reason?.startsWith('Automatic') && 'Automatic. '}
            {sample.verdict?.reason || (data.verdicts_enabled ? '' : 'Verdicts are switched off in Settings.')}
          </p>
        </div>
        <Button
          size="sm" variant="danger"
          isDisabled={pending || !data.verdicts_enabled || (decided === 'malicious' && !sample.confirmations.some((c) => c.outcome === 'failed'))}
          onPress={() => toggle('malicious')} aria-expanded={form === 'malicious'}
        >
          Block…
        </Button>
        <Button
          size="sm" variant="secondary" isDisabled={pending || !data.verdicts_enabled || decided === 'benign'}
          onPress={() => toggle('benign')} aria-expanded={form === 'benign'}
        >
          Mark safe…
        </Button>
        {(form === 'malicious' || form === 'benign') && (
          <div className="edr-form">
            <p>
              {form === 'malicious'
                ? 'Every agent moves this exact file to quarantine, now and whenever it appears again.'
                : 'Every agent releases this exact file from quarantine and stops blocking it.'}
            </p>
            <label>
              <span>Reason (optional)</span>
              <input
                className="field" maxLength={300} value={reason}
                onChange={(e) => setReason(e.currentTarget.value)}
              />
            </label>
            <div className="flex gap-2">
              <Button
                size="sm" variant={form === 'malicious' ? 'danger' : 'primary'}
                isDisabled={pending} onPress={() => void decide(form)}
              >
                {pending ? 'Sending…' : form === 'malicious' ? 'Block everywhere' : 'Release everywhere'}
              </Button>
              <Button size="sm" variant="ghost" onPress={() => setForm(null)}>Cancel</Button>
            </div>
          </div>
        )}
        {decided && (sample.confirmations.length === 0 ? (
          <p className="edr-confirmations">
            No agent has confirmed this yet.
          </p>
        ) : (
          <ul className="edr-confirmations">
            {sample.confirmations.map((c) => (
              <li key={c.agent_id}>
                <b>{c.host ?? c.agent_id.slice(0, 12)}</b>
                <StateTag tone={OUTCOME[c.outcome].tone}>
                  {c.outcome === 'waiting' && !c.online ? 'PC is offline' : OUTCOME[c.outcome].label}
                </StateTag>
                {c.detail && <span>{c.detail}</span>}
              </li>
            ))}
          </ul>
        ))}
      </section>

      {runs.length > 0 && (
        <section>
          <h3 className="edr-heading">Reports</h3>
          <ul className="edr-runs">{runs.map((r) => <RunRow key={r.id} run={r} data={data} act={act} pending={pending} />)}</ul>
        </section>
      )}
    </article>
  )
}
