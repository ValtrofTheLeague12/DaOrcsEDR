import { useState } from 'react'
import { Button } from '@heroui/react/button'
import { OUTCOME, type Act } from './EdrFile'
import { api } from '../api'
import { ago } from '../lib/format'
import type { EdrBlocked, EdrBlocklistResult, EdrSnapshot } from '../types'

// ---------------------------------------------------------------------------
// Hashes that are blocked on every PC, whether or not the EDR has the file.
// The agents search for them in the background and quarantine every copy.
// ---------------------------------------------------------------------------

function Answer({ result }: { result: EdrBlocklistResult }) {
  const refused = Object.entries(result.refused)
  return (
    <div className="edr-form" role="status">
      <p>
        {result.added.length} added
        {result.already.length > 0 && `, ${result.already.length} already on the list`}
        {refused.length > 0 && `, ${refused.length} refused`}
        {result.unreadable.length > 0 && `, ${result.unreadable.length} not a SHA-256`}.
      </p>
      {(refused.length > 0 || result.unreadable.length > 0) && (
        <ul>
          {refused.map(([sha256, why]) => <li key={sha256}><code>{sha256.slice(0, 16)}…</code> {why}</li>)}
          {result.unreadable.map((line) => <li key={line}><code>{line}</code></li>)}
        </ul>
      )}
    </div>
  )
}

function Row({ entry, data, act, pending }: {
  entry: EdrBlocked
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  const [asking, setAsking] = useState(false)
  const searching = (id: string) => data.agents.find((a) => a.id === id)?.search?.running === true
  return (
    <li className="edr-decided">
      <div className="edr-decided-main">
        <p><b>{entry.file_name ?? (entry.note || 'Unnamed file')}</b></p>
        <p>
          <code>{entry.sha256}</code>
          <br />
          Added {ago(entry.added_at)}{entry.file_name && entry.note && `, ${entry.note}`}
        </p>
      </div>
      <ul className="edr-decided-pcs" aria-label="On each PC">
        {entry.confirmations.length === 0 && <li>No agent has answered</li>}
        {entry.confirmations.map((c) => (
          <li key={c.agent_id} title={c.detail ?? undefined}>
            <b>{c.host ?? c.agent_id.slice(0, 12)}</b>
            <span className={`edr-tone-${OUTCOME[c.outcome].tone}`}>
              {c.outcome !== 'waiting' ? OUTCOME[c.outcome].label
                : !c.online ? 'Offline' : searching(c.agent_id) ? 'Searching' : 'No answer yet'}
            </span>
          </li>
        ))}
      </ul>
      <Button
        size="sm" variant="secondary" isDisabled={pending || !data.verdicts_enabled}
        aria-expanded={asking} onPress={() => setAsking(!asking)}
      >
        Allow…
      </Button>
      {asking && (
        <div className="edr-form">
          <p>Every PC puts its quarantined copies back.</p>
          <div className="flex gap-2">
            <Button
              size="sm" variant="primary" isDisabled={pending}
              onPress={() => void act('The hash is still blocked', () => api.edrAllowHash(entry.sha256), 'Hash allowed again')}
            >
              Allow everywhere
            </Button>
            <Button size="sm" variant="ghost" onPress={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      )}
    </li>
  )
}

export default function EdrBlocklist({ data, act, pending }: { data: EdrSnapshot; act: Act; pending: boolean }) {
  const [text, setText] = useState('')
  const [result, setResult] = useState<EdrBlocklistResult | null>(null)
  const list = data.blocklist
  if (!list) return <p className="edr-none">Restart the console to use the blocklist.</p>
  const searching = data.agents.filter((a) => a.search?.running)
  const add = async () => {
    setResult(null)
    const ok = await act('The hashes were not blocked',
      async () => setResult(await api.edrBlockHashes(text)), 'Blocklist sent to every PC')
    if (ok) setText('')
  }
  return (
    <div>
      <div className="edr-blocklist-add">
        <label htmlFor="edr-hashes">Block by SHA-256</label>
        <textarea
          id="edr-hashes" className="field" rows={3} value={text} spellCheck={false}
          placeholder="One per line, with a note if you like" onChange={(e) => setText(e.currentTarget.value)}
        />
        <div>
          <Button
            size="sm" variant="danger" isDisabled={pending || !data.verdicts_enabled || !text.trim()}
            onPress={() => void add()}
          >
            {pending ? 'Sending…' : 'Block on every PC'}
          </Button>
          <p>Copies found on a PC go to quarantine and can be put back.</p>
        </div>
      </div>
      {result && <Answer result={result} />}
      {searching.length > 0 && (
        <p className="edr-none">Searching now: {searching.map((a) => a.host ?? 'a PC').join(', ')}</p>
      )}
      {list.entries.length === 0 ? <p className="edr-none">The blocklist is empty.</p> : (
        <ul className="edr-decided-list">
          {list.entries.map((e) => <Row key={e.sha256} entry={e} data={data} act={act} pending={pending} />)}
        </ul>
      )}
      {list.total > list.entries.length && (
        <p className="edr-none">The newest {list.entries.length} of {list.total} are shown.</p>
      )}
    </div>
  )
}
