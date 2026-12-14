import { useEffect, useRef, useState } from 'react'
import { Alert } from '@heroui/react/alert'
import { Button } from '@heroui/react/button'
import EdrDecisions from '../components/EdrDecisions'
import EdrEndpoints from '../components/EdrEndpoints'
import EdrFile, { RUNS, RunRow, StateTag, verdictState, type Act, type Tone } from '../components/EdrFile'
import EdrSettings from '../components/EdrSettings'
import Icon from '../components/Icon'
import Loading from '../components/Loading'
import SubNav from '../components/SubNav'
import { api, usePoll } from '../api'
import { ago, bytes, shortDuration } from '../lib/format'
import type { EdrJob, EdrSample, EdrSnapshot } from '../types'

// ---------------------------------------------------------------------------
// The EDR: what the endpoints sent, what the analyses found, and the answer.
//
// The two actions with consequences - running the program, and telling every
// endpoint - each open a short form first, so neither is ever one click.
// ---------------------------------------------------------------------------

const POLL_IDLE_MS = 8000
const POLL_RUNNING_MS = 2000

// The steps the orchestrator logs, in order, in words an analyst uses.
const STEPS: [string, string][] = [
  ['static', 'Static analysis'],
  ['reset_vm', 'Reset sandbox'],
  ['start_vm', 'Start sandbox'],
  ['wait_agent', 'Connect sensors'],
  ['wait_sensors', 'Record clean state'],
  ['observe', 'Program running'],
  ['stop_agent', 'Collect results'],
]
const STEP_ALIAS: Record<string, string> = {
  static_analysis: 'static', run_started: 'reset_vm', fit_memory: 'reset_vm',
  network_capture: 'reset_vm', network_capture_unavailable: 'reset_vm',
  wait_guest: 'start_vm', prepare_guest: 'wait_agent', guest_not_updated: 'wait_agent',
  auto_click: 'observe', agent_did_not_finish_cleanly: 'stop_agent', vm_memory_dump: 'stop_agent',
  reset_vm_after: 'stop_agent', dropped_files: 'stop_agent', dropped_files_skipped: 'stop_agent',
  sensors_not_ready: 'wait_sensors',
  deploy_sample: 'wait_sensors', launch: 'observe',
}

function Readiness({ data, onReceiver, starting }: {
  data: EdrSnapshot
  onReceiver: () => void
  starting: boolean
}) {
  const { memory, sandbox, receiver, kafka } = data
  const low = memory.free_mb !== null && memory.needed_mb !== null && memory.free_mb < memory.needed_mb
  const gb = (mb: number) => `${(mb / 1024).toFixed(1)} GB`
  const items: { label: string; value: string; tone: Tone }[] = [
    {
      label: 'Kafka', tone: kafka.reachable ? 'success' : 'danger',
      value: kafka.reachable ? 'connected' : `no answer from ${kafka.address}`,
    },
    {
      label: 'Receiver',
      tone: receiver.running ? 'success' : receiver.running === null ? 'default' : 'danger',
      value: receiver.running ? 'listening' : receiver.running === null ? 'unknown' : 'stopped',
    },
    {
      label: 'Sandbox',
      tone: sandbox.error || sandbox.missing || sandbox.password_set === false ? 'danger' : data.busy ? 'accent' : 'success',
      value: sandbox.error ? 'not configured' : sandbox.missing ? 'not available' : sandbox.password_set === false ? 'password not set'
        : data.busy ? 'in use' : sandbox.running ? 'on' : 'ready',
    },
    {
      label: 'Memory', tone: low ? 'warning' : 'success',
      value: memory.free_mb === null ? 'unknown'
        : low ? `${gb(memory.free_mb)} free, a run needs ${gb(memory.needed_mb!)}`
          : `${gb(memory.free_mb)} free`,
    },
  ]
  return (
    <div className="edr-ready" aria-label="Readiness">
      {items.map((item) => (
        <p key={item.label} className={`edr-tone-${item.tone}`}>
          <i aria-hidden="true" />
          {item.label} <b>{item.value}</b>
        </p>
      ))}
      {receiver.running === false && (
        <Button size="sm" variant="primary" isDisabled={starting} onPress={onReceiver}>
          {starting ? 'Starting…' : 'Start receiver'}
        </Button>
      )}
    </div>
  )
}

function Job({ job, onStop }: { job: EdrJob; onStop: () => void }) {
  const [open, setOpen] = useState(false)
  const at = Math.max(0, STEPS.findIndex(([id]) => id === (STEP_ALIAS[job.step] ?? job.step)))
  const running = job.state === 'running'
  const tone: Tone = running ? 'accent' : job.state === 'done' ? 'success'
    : job.state === 'stopped' ? 'warning' : 'danger'
  const problem = job.state === 'error'
    ? [...job.lines].reverse().find((line) => /did not finish|error/i.test(line)) ?? 'See the log.'
    : null
  const headline = running
    ? job.stopping ? 'Stopping and cleaning up' : job.dynamic ? STEPS[at][1] : 'Static analysis'
    : job.state === 'done' ? 'Analysis finished'
      : job.state === 'stopped' ? 'Analysis stopped' : 'Analysis failed'
  return (
    <section className={`edr-job edr-tone-${tone}`} aria-label="Analysis in progress">
      <div className="edr-job-head">
        <p>
          <b>{headline}</b>
          <span>
            {job.file_name ?? job.sha256.slice(0, 16)}
            {job.dynamic && `, watched for ${shortDuration(job.seconds)}, ${job.internet ? 'with' : 'no'} internet`}
            {`, ${shortDuration(Math.max(1, job.elapsed))}`}
          </span>
        </p>
        <Button size="sm" variant="ghost" onPress={() => setOpen(!open)} aria-expanded={open}>
          {open ? 'Hide log' : 'Show log'}
        </Button>
        {running && (
          <Button size="sm" variant="secondary" isDisabled={job.stopping} onPress={onStop}>Stop</Button>
        )}
      </div>
      {job.dynamic && job.state !== 'done' && (
        <ol className="edr-steps">
          {STEPS.map(([id, label], index) => (
            <li
              key={id} aria-current={running && index === at ? 'step' : undefined}
              className={index < at ? 'is-done' : index > at ? '' : running ? 'is-now' : 'is-failed'}
            >
              {label}
            </li>
          ))}
        </ol>
      )}
      {problem && <p className="edr-run-error">{problem}</p>}
      {open && <pre className="edr-log">{job.lines.join('\n') || 'No output yet.'}</pre>}
    </section>
  )
}

type Stage = 'new' | 'review' | 'decided'
const STAGES: { id: 'all' | Stage; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'new', label: 'New' },
  { id: 'review', label: 'To decide' },
  { id: 'decided', label: 'Decided' },
]

/** Agents leave pictures and documents in place, so a clean one needs no decision. */
const settled = (s: EdrSample) => s.threat?.level === 'quiet' && !!s.file_checks
  && !RUNS.has(s.file_checks.kind)

const stageOf = (s: EdrSample): Stage =>
  (s.verdict || settled(s) ? 'decided' : s.runs.length > 0 ? 'review' : 'new')

function tagOf(sample: EdrSample, data: EdrSnapshot): { label: string; tone: Tone } {
  if (sample.auto?.state === 'running'
    || (data.job?.state === 'running' && data.job.sha256 === sample.sha256)) {
    return { label: 'Analysing', tone: 'accent' }
  }
  const state = verdictState(sample)
  if (state) return { label: state.tag, tone: state.tone }
  if (settled(sample)) return { label: 'Nothing found', tone: 'success' }
  if (sample.threat?.level === 'malicious') return { label: 'Malicious', tone: 'danger' }
  if (sample.threat?.level === 'suspicious') return { label: 'Suspicious', tone: 'warning' }
  return sample.runs.length > 0 ? { label: 'To decide', tone: 'default' } : { label: 'New', tone: 'default' }
}

function Upload({ act, pending, onAdded }: { act: Act; pending: boolean; onAdded: (sha256: string) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const add = async (file: File) => {
    let sha256 = ''
    const ok = await act('The file was not added', async () => { sha256 = (await api.edrUpload(file)).sha256 }, `${file.name} added`)
    if (!ok) return
    onAdded(sha256)
    await act('The file was added, but the analysis did not start',
      () => api.edrAnalyse({ sha256, dynamic: false }), 'Static analysis started')
  }
  return (
    <>
      <input
        ref={input} type="file" hidden aria-label="File to analyse"
        onChange={(e) => {
          const file = e.currentTarget.files?.[0]
          e.currentTarget.value = ''
          if (file) void add(file)
        }}
      />
      <Button size="sm" variant="secondary" isDisabled={pending} onPress={() => input.current?.click()}>
        Analyse a file…
      </Button>
    </>
  )
}

function Files({ data, act, pending, picked, setPicked }: {
  data: EdrSnapshot
  act: Act
  pending: boolean
  picked: string | null
  setPicked: (sha256: string) => void
}) {
  const [filter, setFilter] = useState('')
  const [stage, setStage] = useState<'all' | Stage>('all')

  const text = filter.trim().toLowerCase()
  const shown = data.queue.filter((s) => (stage === 'all' || stageOf(s) === stage)
    && (!text || `${s.file_name} ${s.sha256} ${s.machines.map((m) => m.host).join(' ')}`.toLowerCase().includes(text)))
  const sample = data.queue.find((s) => s.sha256 === picked) ?? shown[0]

  if (data.queue.length === 0) {
    return (
      <div className="edr-empty">
        <Icon name="clamd" size={26} />
        <h2>No files received yet</h2>
        <p>
          Downloads on your PCs appear here.
          {data.receiver.running === false && ' The receiver is stopped.'}
        </p>
        {data.blocklist && <Upload act={act} pending={pending} onAdded={setPicked} />}
      </div>
    )
  }

  return (
    <div className="edr-layout">
      <section className="edr-queue" aria-label="Received files">
        <div className="edr-queue-head">
          <input
            className="field" type="search" placeholder="Search name, host or SHA-256"
            aria-label="Search received files" value={filter}
            onChange={(e) => setFilter(e.currentTarget.value)}
          />
          {data.blocklist && <Upload act={act} pending={pending} onAdded={setPicked} />}
          <div className="edr-stages" role="group" aria-label="Show">
            {STAGES.map(({ id, label }) => (
              <button key={id} type="button" aria-pressed={stage === id} onClick={() => setStage(id)}>
                {label}{' '}
                <span>{id === 'all' ? data.queue.length : data.queue.filter((s) => stageOf(s) === id).length}</span>
              </button>
            ))}
          </div>
        </div>
        {shown.length === 0 ? <p className="edr-none">No file matches.</p> : (
          <ul>
            {shown.map((s) => {
              const tag = tagOf(s, data)
              return (
                <li key={s.sha256}>
                  <button
                    type="button" className="edr-queue-row"
                    aria-current={s.sha256 === sample?.sha256 || undefined}
                    onClick={() => setPicked(s.sha256)}
                  >
                    <span className="min-w-0 flex-1">
                      <b>{s.file_name ?? 'Unnamed file'}</b>
                      <small>{s.host ?? 'unknown'}{s.machines.length > 1 && ` +${s.machines.length - 1}`}, {bytes(s.file_size)}, {ago(s.received_at)}</small>
                    </span>
                    <StateTag tone={tag.tone}>{tag.label}</StateTag>
                  </button>
                </li>
              )
            })}
          </ul>
        )}
      </section>
      {/* Keyed, so a form opened for one file can never act on another. */}
      {sample && <EdrFile key={sample.sha256} sample={sample} data={data} act={act} pending={pending} />}
    </div>
  )
}

export default function Edr() {
  const [interval, setPoll] = useState(POLL_IDLE_MS)
  const { data, error, loading, refresh } = usePoll(api.edr, interval)
  const [tab, setTab] = useState('files')
  const [picked, setPicked] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const [notice, setNotice] = useState<{
    tone: 'success' | 'danger'
    title: string
    detail?: string
  } | null>(null)

  const running = data?.job?.state === 'running' || data?.busy === true
  useEffect(() => setPoll(running ? POLL_RUNNING_MS : POLL_IDLE_MS), [running])

  // Good news leaves by itself; a failure stays until the next action.
  useEffect(() => {
    if (notice?.tone !== 'success') return
    const id = window.setTimeout(() => setNotice(null), 5000)
    return () => window.clearTimeout(id)
  }, [notice])

  const act: Act = async (failed, call, done) => {
    setPending(true)
    setNotice(null)
    try {
      await call()
      setNotice({ tone: 'success', title: done })
      return true
    } catch (exc) {
      setNotice({ tone: 'danger', title: failed, detail: exc instanceof Error ? exc.message : String(exc) })
      return false
    } finally {
      setPending(false)
      refresh()
    }
  }

  if (loading && !data) return <Loading label="the EDR queue" />

  return (
    <div className="network-page edr-page">
      <header className="edr-head">
        <h1 className="page-title">EDR</h1>
        {data && (
          <Readiness
            data={data} starting={pending}
            onReceiver={() => void act(
              'The receiver did not start', () => api.edrStartReceiver(), 'Receiver opened in its own window')}
          />
        )}
      </header>

      <SubNav
        active={tab} onChange={setTab}
        tabs={[
          { id: 'files', label: 'Received files', icon: 'artifacts' },
          { id: 'decisions', label: 'Blocked and released', icon: 'clamd' },
          {
            id: 'endpoints', icon: 'machine',
            label: data && data.alerts.length > 0 ? `Endpoints (${data.alerts.length})` : 'Endpoints',
          },
          { id: 'runs', label: 'All analyses', icon: 'file-text' },
          { id: 'settings', label: 'Settings', icon: 'wrench' },
        ]}
      />

      {error && (
        <Alert status="danger">
          <Alert.Title>Cannot read the EDR</Alert.Title>
          <Alert.Description>{error}</Alert.Description>
        </Alert>
      )}
      {notice && (
        <Alert status={notice.tone}>
          <Alert.Title>{notice.title}</Alert.Title>
          {notice.detail && <Alert.Description>{notice.detail}</Alert.Description>}
        </Alert>
      )}
      {data?.job && tab !== 'settings' && (
        <Job
          job={data.job}
          onStop={() => void act('Could not stop the analysis', api.edrStop, 'Stopping the analysis')}
        />
      )}

      {data && tab === 'files' && (
        <Files data={data} act={act} pending={pending} picked={picked} setPicked={setPicked} />
      )}
      {data && tab === 'decisions' && (
        <EdrDecisions
          data={data} act={act} pending={pending}
          onOpen={(sha256) => { setPicked(sha256); setTab('files') }}
          onSettings={() => {
            setTab('settings')
            // After the tab is shown; a hidden heading cannot be scrolled to.
            window.setTimeout(() => document.getElementById('edr-group-auto')?.scrollIntoView({ block: 'start' }), 50)
          }}
        />
      )}
      {data && tab === 'endpoints' && <EdrEndpoints data={data} act={act} pending={pending} />}
      {data && tab === 'runs' && (data.runs.length === 0
        ? <p className="edr-none">No analysis yet.</p>
        : <ul className="edr-runs">{data.runs.map((r) => <RunRow key={r.id} run={r} named data={data} act={act} pending={pending} />)}</ul>)}
      {/* Hidden, not removed: unsaved changes survive a look at another tab. */}
      <div hidden={tab !== 'settings'}><EdrSettings onSaved={refresh} /></div>
    </div>
  )
}
