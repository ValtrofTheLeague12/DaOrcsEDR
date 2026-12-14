import { useState } from 'react'
import { Button } from '@heroui/react/button'
import EdrBlocklist from './EdrBlocklist'
import { OUTCOME, StateTag, verdictState, type Act } from './EdrFile'
import { api } from '../api'
import { ago } from '../lib/format'
import type { EdrSample, EdrSnapshot } from '../types'

// ---------------------------------------------------------------------------
// What is blocked, what is not, who decided it, and whether each PC did it.
// ---------------------------------------------------------------------------

type View = 'blocked' | 'released' | 'waiting' | 'list'
const VIEWS: { id: View; label: string; none: string }[] = [
  { id: 'blocked', label: 'Blocked', none: 'No file is blocked.' },
  { id: 'released', label: 'Released', none: 'No file was released.' },
  { id: 'waiting', label: 'Not decided', none: 'Every file has a decision.' },
  { id: 'list', label: 'Blocklist', none: '' },
]

const viewOf = (s: EdrSample): View =>
  (!s.verdict ? 'waiting' : s.verdict.verdict === 'malicious' ? 'blocked' : 'released')

function Automatic({ data, onSettings }: { data: EdrSnapshot; onSettings: () => void }) {
  const { auto } = data
  const publishers = auto.trusted_publishers?.length ?? 0
  const rules = [
    auto.block_malicious && 'block clear malware',
    auto.release_known && 'release known programs',
    auto.release_trusted && publishers > 0 && 'release files of trusted publishers',
    auto.sandbox && 'run undecided files in the sandbox',
  ].filter(Boolean)
  const idle = rules.length > 0 && data.receiver.running === false
  return (
    <section className={`edr-auto edr-tone-${rules.length === 0 ? 'default' : idle ? 'warning' : 'accent'}`}>
      <div className="min-w-0 flex-1">
        <h2>Automatic decisions: {rules.length > 0 ? 'on' : 'off'}</h2>
        <p>
          {rules.length === 0 ? 'Every file waits for you.'
            : `${rules.join(', ')[0].toUpperCase()}${rules.join(', ').slice(1)}.`}
          {idle && ' Paused: the receiver is stopped.'}
        </p>
      </div>
      <Button size="sm" variant="secondary" onPress={onSettings}>
        {rules.length > 0 ? 'Change' : 'Set up'}
      </Button>
    </section>
  )
}

function Row({ sample, data, act, pending, onOpen }: {
  sample: EdrSample
  data: EdrSnapshot
  act: Act
  pending: boolean
  onOpen: () => void
}) {
  const [asking, setAsking] = useState(false)
  const state = verdictState(sample)
  const blocked = sample.verdict?.verdict === 'malicious'
  const at = sample.verdict?.decided_at
  const why = sample.verdict?.reason?.replace(/^Automatic: /, '')
  const change = async () => {
    const ok = await act(
      'The decision was not sent',
      () => api.edrVerdict(sample.sha256, blocked ? 'benign' : 'malicious', ''),
      blocked ? 'Release sent to every endpoint' : 'Block sent to every endpoint',
    )
    if (ok) setAsking(false)
  }
  return (
    <li className="edr-decided">
      <div className="edr-decided-main">
        <p>
          <button type="button" className="edr-link" onClick={onOpen}>{sample.file_name ?? 'Unnamed file'}</button>
          <StateTag tone={state?.tone ?? 'warning'}>{state?.tag ?? (sample.runs.length > 0 ? 'To decide' : 'New')}</StateTag>
        </p>
        <p>
          {sample.verdict ? (
            <>
              {sample.verdict.by === 'automatic' ? 'Decided automatically' : 'Decided by you'}
              {at ? `, ${ago(at)}` : ''}
              {why && `. ${why[0].toUpperCase()}${why.slice(1)}`}
            </>
          ) : `Not blocked. Received ${ago(sample.received_at)} from ${sample.host ?? 'an unknown endpoint'}.`}
        </p>
      </div>
      {sample.verdict && (
        <ul className="edr-decided-pcs" aria-label="On each PC">
          {sample.confirmations.length === 0 && <li>No agent has confirmed it</li>}
          {sample.confirmations.map((c) => (
            <li key={c.agent_id} title={c.detail ?? undefined}>
              <b>{c.host ?? c.agent_id.slice(0, 12)}</b>
              <span className={`edr-tone-${OUTCOME[c.outcome].tone}`}>
                {c.outcome === 'waiting' && !c.online ? 'Offline, not done yet' : OUTCOME[c.outcome].label}
              </span>
            </li>
          ))}
        </ul>
      )}
      {sample.verdict ? (
        <Button
          size="sm" variant="secondary" isDisabled={pending || !data.verdicts_enabled}
          aria-expanded={asking} onPress={() => setAsking(!asking)}
        >
          {blocked ? 'Release…' : 'Block…'}
        </Button>
      ) : <Button size="sm" variant="primary" onPress={onOpen}>Review</Button>}
      {asking && (
        <div className="edr-form">
          <p>
            {blocked
              ? 'Every agent puts this exact file back and stops blocking it.'
              : 'Every agent moves this exact file to quarantine, now and whenever it appears again.'}
          </p>
          <div className="flex gap-2">
            <Button size="sm" variant={blocked ? 'primary' : 'danger'} isDisabled={pending} onPress={() => void change()}>
              {pending ? 'Sending…' : blocked ? 'Release everywhere' : 'Block everywhere'}
            </Button>
            <Button size="sm" variant="ghost" onPress={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      )}
    </li>
  )
}

export default function EdrDecisions({ data, act, pending, onOpen, onSettings }: {
  data: EdrSnapshot
  act: Act
  pending: boolean
  onOpen: (sha256: string) => void
  onSettings: () => void
}) {
  const [view, setView] = useState<View>('blocked')
  const shown = data.queue.filter((s) => viewOf(s) === view)
    .sort((a, b) => (b.verdict?.decided_at ?? 0) - (a.verdict?.decided_at ?? 0))
  return (
    <div className="edr-decisions">
      <Automatic data={data} onSettings={onSettings} />
      <div className="edr-stages" role="group" aria-label="Show">
        {VIEWS.map(({ id, label }) => (
          <button key={id} type="button" aria-pressed={view === id} onClick={() => setView(id)}>
            {label} <span>{id === 'list' ? data.blocklist?.total ?? 0 : data.queue.filter((s) => viewOf(s) === id).length}</span>
          </button>
        ))}
      </div>
      {view === 'list' ? <EdrBlocklist data={data} act={act} pending={pending} />
        : shown.length === 0 ? <p className="edr-none">{VIEWS.find((v) => v.id === view)!.none}</p> : (
        <ul className="edr-decided-list">
          {shown.map((s) => (
            <Row key={s.sha256} sample={s} data={data} act={act} pending={pending} onOpen={() => onOpen(s.sha256)} />
          ))}
        </ul>
      )}
    </div>
  )
}
