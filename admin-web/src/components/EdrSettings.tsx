import { useCallback, useEffect, useMemo, useState } from 'react'
import { Alert } from '@heroui/react/alert'
import { Button } from '@heroui/react/button'
import Loading from './Loading'
import { api } from '../api'
import type { EdrOption, EdrSettingsSnapshot } from '../types'

// ---------------------------------------------------------------------------
// The editable part of edr/config.yaml.
//
// Nothing is written until Save: several of these only make sense together, and
// a run could start between two of them. The server checks every value again
// and writes all of them or none.
// ---------------------------------------------------------------------------

type Draft = Record<string, boolean | string>

const asDraft = (option: EdrOption) =>
  option.type === 'switch' ? Boolean(option.value)
    : Array.isArray(option.value) ? option.value.join('\n') : String(option.value)

const asNames = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)

const asValue = (option: EdrOption, value: boolean | string) =>
  (option.type === 'number' ? Number(value) : option.type === 'list' ? asNames(String(value)) : value)

/** The problem with a typed value, or null. */
function problemOf(option: EdrOption, value: boolean | string): string | null {
  if (option.type === 'number') {
    const n = Number(value)
    return value !== '' && Number.isInteger(n) && n >= option.min! && n <= option.max!
      ? null : `Use ${option.min} to ${option.max}.`
  }
  if (option.type === 'list') {
    return asNames(String(value)).some((name) => name.length > 200) ? 'One name is too long.' : null
  }
  if (option.type === 'text') {
    return /^[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}$/.test(String(value))
      ? null : 'Use an address and a port, like 192.168.56.1:9092.'
  }
  return null
}

function Row({ option, value, changed, onChange }: {
  option: EdrOption
  value: boolean | string
  changed: boolean
  onChange: (next: boolean | string) => void
}) {
  const id = `edr-setting-${option.key}`
  const problem = problemOf(option, value)
  const warning = option.type === 'switch' && value === true ? option.warning : null
  return (
    <div className={`edr-setting${changed ? ' is-changed' : ''}`}>
      <div className="min-w-0">
        <label htmlFor={id}>{option.label}</label>
        {option.detail && <p id={`${id}-help`}>{option.detail}</p>}
        {warning && <p className="edr-setting-warning">{warning}</p>}
        {problem && <p className="edr-setting-problem">{problem}</p>}
      </div>
      {option.type === 'switch' ? (
        <button
          id={id} type="button" role="switch" aria-checked={value === true}
          aria-describedby={`${id}-help`} className="edr-switch"
          onClick={() => onChange(value !== true)}
        >
          <span aria-hidden="true" />
        </button>
      ) : option.type === 'list' ? (
        <textarea
          id={id} className="field edr-names" rows={3} value={String(value)} spellCheck={false}
          aria-describedby={`${id}-help`} aria-invalid={problem !== null}
          onChange={(e) => onChange(e.currentTarget.value)}
        />
      ) : (
        <span className={`edr-input${option.type === 'text' ? ' is-wide' : ''}`}>
          <input
            id={id} className="field" value={String(value)} aria-describedby={`${id}-help`}
            aria-invalid={problem !== null} spellCheck={false}
            inputMode={option.type === 'number' ? 'numeric' : undefined}
            onChange={(e) => onChange(option.type === 'number'
              ? e.currentTarget.value.replace(/\D/g, '').slice(0, 6) : e.currentTarget.value.trim())}
          />
          {option.unit && <span>{option.unit}</span>}
        </span>
      )}
    </div>
  )
}

export default function EdrSettings({ onSaved }: { onSaved: () => void }) {
  const [data, setData] = useState<EdrSettingsSnapshot | null>(null)
  const [draft, setDraft] = useState<Draft>({})
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [restart, setRestart] = useState(false)

  const load = useCallback(() => {
    api.edrSettings().then((next) => { setData(next); setError(null) })
      .catch((exc) => setError(exc instanceof Error ? exc.message : String(exc)))
  }, [])
  useEffect(load, [load])

  const options = useMemo(() => data?.groups.flatMap((g) => g.options) ?? [], [data])
  const changed = options.filter((o) => o.key in draft && draft[o.key] !== asDraft(o))
  const invalid = changed.some((o) => problemOf(o, draft[o.key]) !== null)

  const run = async (call: () => Promise<void>) => {
    setSaving(true)
    setError(null)
    setNotice(null)
    try {
      await call()
      onSaved()
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc))
    } finally {
      setSaving(false)
    }
  }

  const save = () => run(async () => {
    const next = await api.saveEdrSettings(Object.fromEntries(changed.map((o) =>
      [o.key, asValue(o, draft[o.key])])))
    setData(next)
    setDraft({})
    setRestart(restart || next.restart_receiver === true)
    setNotice('Settings saved.')
  })

  const restartReceiver = () => run(async () => {
    await api.edrStartReceiver(true)
    setRestart(false)
    setNotice('Receiver restarted with the new settings.')
  })

  if (!data) {
    return error ? (
      <Alert status="danger">
        <Alert.Title>Cannot read the settings</Alert.Title>
        <Alert.Description>{error}</Alert.Description>
      </Alert>
    ) : <Loading label="the EDR settings" />
  }

  const { sandbox } = data
  return (
    <div className="edr-settings">
      {data.groups.map((group) => (
        <section key={group.id} className="edr-settings-group" aria-labelledby={`edr-group-${group.id}`}>
          <header>
            <h2 id={`edr-group-${group.id}`}>{group.label}</h2>
            {group.detail && <p>{group.detail}</p>}
            {group.id === 'run' && (
              <p>
                VM <b>{sandbox.name}</b>, reset to <b>{sandbox.snapshot}</b> for every run.
              </p>
            )}
          </header>
          <div className="edr-settings-rows">
            {group.options.map((option) => (
              <Row
                key={option.key} option={option}
                value={draft[option.key] ?? asDraft(option)}
                changed={changed.includes(option)}
                onChange={(next) => { setDraft({ ...draft, [option.key]: next }); setNotice(null) }}
              />
            ))}
          </div>
        </section>
      ))}

      <p className="edr-settings-foot">
        Saved in {data.file}.
      </p>

      {(changed.length > 0 || error || notice || restart) && (
        <div className="edr-savebar" role="status">
          <p className={error ? 'text-danger' : undefined}>
            {error ?? (changed.length > 0
              ? `${changed.length} unsaved ${changed.length === 1 ? 'change' : 'changes'}`
              : restart ? 'Saved. Restart the receiver so it uses the new settings.' : notice)}
          </p>
          {changed.length > 0 ? (
            <>
              <Button size="sm" variant="ghost" isDisabled={saving} onPress={() => { setDraft({}); setError(null) }}>
                Discard
              </Button>
              <Button size="sm" variant="primary" isDisabled={saving || invalid} onPress={() => void save()}>
                {saving ? 'Saving…' : 'Save changes'}
              </Button>
            </>
          ) : restart && (
            <Button size="sm" variant="primary" isDisabled={saving} onPress={() => void restartReceiver()}>
              {saving ? 'Restarting…' : 'Restart receiver'}
            </Button>
          )}
        </div>
      )}
    </div>
  )
}
