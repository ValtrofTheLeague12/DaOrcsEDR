import { useState } from 'react'
import { Button } from '@heroui/react/button'
import Icon from './Icon'
import { StateTag, type Act, type Tone } from './EdrFile'
import { api } from '../api'
import { ago } from '../lib/format'
import type { EdrAgent, EdrAlert, EdrCommand, EdrSnapshot } from '../types'

// ---------------------------------------------------------------------------
// The PCs with an agent: what looked suspicious on them, and the two ways to
// act at once - end one program, or cut one PC off.
//
// A command is only "done" when the agent answered. Until then the page says
// that it waits, because a PC that is switched off does nothing.
// ---------------------------------------------------------------------------

const ORDER: Record<EdrCommand['action'], string> = {
  kill: 'End program', isolate: 'Isolate', release: 'Reconnect',
}
const ORDER_STATE: Record<EdrCommand['state'], { label: string; tone: Tone }> = {
  sent: { label: 'waiting for the PC', tone: 'accent' },
  done: { label: 'done', tone: 'success' },
  failed: { label: 'failed', tone: 'danger' },
  expired: { label: 'no answer in time', tone: 'warning' },
}

function Order({ order }: { order: EdrCommand }) {
  const state = ORDER_STATE[order.state]
  return (
    <p className={`edr-order edr-tone-${state.tone}`}>
      <b>{ORDER[order.action]}:</b> {state.label}
      {order.detail && `, ${order.detail}`}
      <span> {ago(order.issued_at)}</span>
    </p>
  )
}

function AlertRow({ alert, data, act, pending }: {
  alert: EdrAlert
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  const [asking, setAsking] = useState(false)
  const { process } = alert
  const order = data.commands.find((c) =>
    c.action === 'kill' && c.agent_id === alert.agent_id && c.pid === process.pid
    && c.issued_at >= alert.at - 60)
  const over = alert.action === 'ended' || order?.state === 'done'
  const kill = async () => {
    if (await act('The program was not ended',
      () => api.edrCommand({ action: 'kill', alert_id: alert.id }), 'Order sent to the PC')) setAsking(false)
  }
  return (
    <li className="edr-alert">
      <div className="edr-alert-main">
        <p className="edr-run-title">
          <b>{alert.description}</b>
          <StateTag tone={alert.severity === 'high' ? 'danger' : 'warning'}>
            {alert.severity === 'high' ? 'High' : 'Medium'}
          </StateTag>
          {alert.action === 'ended' && <StateTag tone="success">Program ended by the agent</StateTag>}
          {alert.action === 'failed' && <StateTag tone="danger">Could not be ended</StateTag>}
          <span>{ago(alert.at)}</span>
        </p>
        <p className="edr-alert-where">
          <b>{process.name ?? 'Unknown program'}</b> on <b>{alert.host ?? 'an unknown PC'}</b>
          {process.user && `, as ${process.user}`}
          {process.parent && `, started by ${process.parent}`}
        </p>
        {process.command && <code className="edr-command">{process.command}</code>}
        {order && <Order order={order} />}
      </div>
      <div className="edr-actions">
        {!over && process.pid && (
          <Button
            size="sm" variant="danger" isDisabled={pending || !data.commands_enabled || order?.state === 'sent'}
            onPress={() => setAsking(!asking)} aria-expanded={asking}
          >
            End program…
          </Button>
        )}
        <Button
          size="sm" variant="ghost" isDisabled={pending}
          onPress={() => void act('The alert was not dismissed', () => api.edrDismissAlert(alert.id), 'Alert dismissed')}
        >
          Dismiss
        </Button>
      </div>
      {asking && !over && (
        <div className="edr-form">
          <p>
            Ends <b>{process.name}</b> (process {process.pid}) on <b>{alert.host}</b> and everything it
            started. Unsaved work in it is lost.
          </p>
          <div className="flex gap-2">
            <Button size="sm" variant="danger" isDisabled={pending} onPress={() => void kill()}>End it now</Button>
            <Button size="sm" variant="ghost" onPress={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      )}
    </li>
  )
}

function AgentRow({ agent, data, act, pending }: {
  agent: EdrAgent
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  const [asking, setAsking] = useState(false)
  const order = data.commands.find((c) => c.agent_id === agent.id && c.action !== 'kill')
  const action = agent.isolated ? 'release' : 'isolate'
  const send = async () => {
    if (await act('The command was not sent',
      () => api.edrCommand({ action, agent_id: agent.id }), 'Order sent to the PC')) setAsking(false)
  }
  return (
    <li className="edr-alert">
      <div className="edr-alert-main">
        <p className="edr-run-title">
          <b>{agent.host ?? agent.id.slice(0, 12)}</b>
          <StateTag tone={agent.online ? 'success' : 'default'}>{agent.online ? 'Online' : 'Offline'}</StateTag>
          {agent.isolated && <StateTag tone="danger">Isolated</StateTag>}
        </p>
        <p className="edr-run-scores">
          Agent {agent.version ?? 'unknown'}, last heard {ago(agent.last_seen)}
          {agent.online && !agent.watching && '. Running programs are not watched.'}
          {agent.search?.running && `. Searching for blocked files, ${agent.search.files ?? 0} read`}
        </p>
        {order && <Order order={order} />}
      </div>
      <div className="edr-actions">
        <Button
          size="sm" variant={agent.isolated ? 'primary' : 'secondary'}
          isDisabled={pending || !data.commands_enabled}
          onPress={() => setAsking(!asking)} aria-expanded={asking}
        >
          {agent.isolated ? 'Reconnect…' : 'Isolate…'}
        </Button>
      </div>
      {asking && (
        <div className="edr-form">
          <p>
            {agent.isolated
              ? <>Opens the network of <b>{agent.host}</b> again.</>
              : (
                <>
                  Cuts <b>{agent.host}</b> off from everything except this EDR, also after a restart,
                  until you reconnect it.
                </>
              )}
            {!agent.online && ' The PC is offline, so this happens when it is back, within 7 days.'}
          </p>
          <div className="flex gap-2">
            <Button
              size="sm" variant={agent.isolated ? 'primary' : 'danger'}
              isDisabled={pending} onPress={() => void send()}
            >
              {agent.isolated ? 'Reconnect now' : 'Isolate now'}
            </Button>
            <Button size="sm" variant="ghost" onPress={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      )}
    </li>
  )
}

export default function EdrEndpoints({ data, act, pending }: {
  data: EdrSnapshot
  act: Act
  pending: boolean
}) {
  if (data.agents.length === 0 && data.alerts.length === 0) {
    return (
      <div className="edr-empty">
        <Icon name="machine" size={26} />
        <h2>No agent has reported yet</h2>
        <p>
          Install the agent on a PC to see it here.
          {data.receiver.running === false && ' The receiver is stopped.'}
        </p>
      </div>
    )
  }
  return (
    <div className="edr-endpoints">
      <section aria-labelledby="edr-alerts">
        <h2 id="edr-alerts" className="edr-heading">Suspicious programs</h2>
        {data.alerts.length === 0
          ? <p className="edr-none">Nothing suspicious was seen running.</p>
          : (
            <ul className="edr-runs">
              {data.alerts.map((a) => <AlertRow key={a.id} alert={a} data={data} act={act} pending={pending} />)}
            </ul>
          )}
      </section>
      <section aria-labelledby="edr-pcs">
        <h2 id="edr-pcs" className="edr-heading">PCs</h2>
        {!data.commands_enabled && <p className="edr-none">Commands are switched off in Settings.</p>}
        <ul className="edr-runs">
          {data.agents.map((a) => <AgentRow key={a.id} agent={a} data={data} act={act} pending={pending} />)}
        </ul>
      </section>
    </div>
  )
}
