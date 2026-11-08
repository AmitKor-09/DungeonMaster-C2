import { type RefObject, useState } from 'react'
import { useTaskQueue } from '../../hooks/useTaskQueue'
import { type SessionConsoleHandle } from './SessionConsole'
import { type RichContent, detectOutputType } from './RichOutput'
import { SCHEMA } from './TaskBuilder'

interface Props {
  sessionId:     string
  consoleRef:    RefObject<SessionConsoleHandle>
  onRichOutput:  (c: RichContent) => void
  onTaskQueued?: (type: string, taskId: string, args: Record<string, unknown>) => void
}

const CAT_ABBR: Record<string, string> = {
  file: 'FILE', enum: 'ENUM', collect: 'COLL', cred: 'CRED',
  priv: 'PRIV', persist: 'PERS', antifor: 'ANTI', lateral: 'LAT', inject: 'INJ',
}

const fieldStyle: React.CSSProperties = {
  width: '100%',
  background: 'var(--dm-bg)',
  border: '1px solid var(--dm-border)',
  color: 'var(--dm-text-hi)',
  fontSize: '0.65rem',
  padding: '0.2rem 0.35rem',
  outline: 'none',
  boxSizing: 'border-box',
  fontFamily: 'inherit',
}

export function ModulePanel({ sessionId, consoleRef, onRichOutput, onTaskQueued }: Props) {
  const [open, setOpen]       = useState(true)
  const [catIdx, setCatIdx]   = useState(0)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [values, setValues]   = useState<Record<string, string>>({})
  const [running, setRunning] = useState<Set<string>>(new Set())

  const { queueTask, pollOutput } = useTaskQueue(sessionId)

  const cat = SCHEMA[catIdx]

  function selectCat(i: number) {
    setCatIdx(i)
    setExpanded(null)
    setValues({})
  }

  function toggleMethod(methodKey: string) {
    if (expanded === methodKey) {
      setExpanded(null)
      setValues({})
    } else {
      setExpanded(methodKey)
      setValues({})
    }
  }

  function setVal(key: string, v: string) {
    setValues(prev => ({ ...prev, [key]: v }))
  }

  async function runMethod(type: string, method: string, extraArgs: Record<string, unknown>) {
    const key = `${type}/${method}`
    if (running.has(key)) return
    setRunning(prev => new Set(prev).add(key))
    consoleRef.current?.writeln(`\x1b[35m[${key}]\x1b[0m`)
    const args = { method, ...extraArgs }
    try {
      const taskId = await queueTask(type, args)
      onTaskQueued?.(type, taskId, args)
      const bytes = await pollOutput(taskId, 180_000)
      if (!bytes) {
        consoleRef.current?.writeln('\x1b[90m(no output)\x1b[0m')
        return
      }
      const rich = detectOutputType(bytes, key)
      if (rich) {
        consoleRef.current?.writeln('\x1b[90m[→ output panel]\x1b[0m')
        onRichOutput(rich)
      } else {
        consoleRef.current?.writeln(new TextDecoder().decode(bytes))
      }
    } catch (err) {
      consoleRef.current?.writeln(`\x1b[31m${(err as Error).message}\x1b[0m`)
    } finally {
      setRunning(prev => { const s = new Set(prev); s.delete(key); return s })
    }
  }

  function submitMethod(type: string, method: string, argDefs: typeof cat.methods[0]['args']) {
    const missing = argDefs.filter(a => a.required && !(values[a.key] ?? a.default ?? '').trim())
    if (missing.length) return
    const extra: Record<string, unknown> = {}
    for (const a of argDefs) {
      const v = values[a.key] ?? a.default ?? ''
      if (v === '') continue
      extra[a.key] = a.type === 'number' ? Number(v) : v
    }
    runMethod(type, method, extra)
  }

  if (!open) {
    return (
      <div
        style={{
          width: '20px',
          flexShrink: 0,
          borderRight: '1px solid var(--dm-border)',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          paddingTop: '10px',
          cursor: 'pointer',
          background: 'var(--dm-surface)',
          userSelect: 'none',
        }}
        onClick={() => setOpen(true)}
        title="Open module panel"
      >
        <span style={{
          color: 'var(--dm-text-lo)',
          fontSize: '0.6rem',
          writingMode: 'vertical-lr',
          letterSpacing: '0.1em',
          transform: 'rotate(180deg)',
        }}>
          MODULES ►
        </span>
      </div>
    )
  }

  return (
    <div
      style={{
        width: '252px',
        flexShrink: 0,
        borderRight: '1px solid var(--dm-border)',
        display: 'flex',
        flexDirection: 'column',
        background: 'var(--dm-surface)',
        overflow: 'hidden',
      }}
    >
      {/* Header */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '0.3rem 0.6rem',
        borderBottom: '1px solid var(--dm-border)',
        flexShrink: 0,
      }}>
        <span style={{ color: 'var(--dm-text-mid)', fontSize: '0.62rem', letterSpacing: '0.1em' }}>
          MODULES
        </span>
        <button
          onClick={() => setOpen(false)}
          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--dm-text-lo)', padding: '1px 4px', fontSize: '0.62rem', lineHeight: 1 }}
          title="Collapse"
        >
          ◄
        </button>
      </div>

      {/* Category tabs */}
      <div style={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: '2px',
        padding: '4px',
        borderBottom: '1px solid var(--dm-border)',
        flexShrink: 0,
      }}>
        {SCHEMA.map((c, i) => (
          <button
            key={c.type}
            onClick={() => selectCat(i)}
            style={{
              background: i === catIdx ? 'var(--dm-raised)' : 'none',
              border: i === catIdx ? `1px solid ${c.color}40` : '1px solid transparent',
              borderBottom: i === catIdx ? `2px solid ${c.color}` : '2px solid transparent',
              color: i === catIdx ? c.color : 'var(--dm-text-lo)',
              fontSize: '0.58rem',
              padding: '2px 5px',
              cursor: 'pointer',
              borderRadius: '2px 2px 0 0',
              fontFamily: 'inherit',
              letterSpacing: '0.08em',
              lineHeight: 1.5,
              transition: 'color 0.1s',
            }}
            onMouseEnter={e => { if (i !== catIdx) e.currentTarget.style.color = 'var(--dm-text-mid)' }}
            onMouseLeave={e => { if (i !== catIdx) e.currentTarget.style.color = 'var(--dm-text-lo)' }}
          >
            {CAT_ABBR[c.type] ?? c.type.toUpperCase().slice(0, 4)}
          </button>
        ))}
      </div>

      {/* Method list */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '3px 0' }}>
        {cat.methods.map(m => {
          const runKey    = `${cat.type}/${m.method}`
          const isExp     = expanded === m.method
          const isRunning = running.has(runKey)
          const noArgs    = m.args.length === 0

          return (
            <div key={m.method}>
              <button
                onClick={() => noArgs ? runMethod(cat.type, m.method, {}) : toggleMethod(m.method)}
                disabled={isRunning}
                title={m.desc}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  background: isExp ? 'var(--dm-raised)' : 'none',
                  border: 'none',
                  borderLeft: isExp ? `2px solid ${cat.color}` : '2px solid transparent',
                  color: isRunning ? 'var(--dm-accent)' : isExp ? 'var(--dm-text-hi)' : 'var(--dm-text-mid)',
                  fontSize: '0.72rem',
                  padding: '0.28rem 0.55rem',
                  cursor: isRunning ? 'default' : 'pointer',
                  fontFamily: 'inherit',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  transition: 'color 0.1s, background 0.1s',
                  gap: '4px',
                }}
                onMouseEnter={e => { if (!isExp && !isRunning) e.currentTarget.style.color = 'var(--dm-text-hi)' }}
                onMouseLeave={e => { if (!isExp && !isRunning) e.currentTarget.style.color = isExp ? 'var(--dm-text-hi)' : 'var(--dm-text-mid)' }}
              >
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>
                  {m.label}
                </span>
                {isRunning ? (
                  <span style={{ fontSize: '0.55rem', color: 'var(--dm-accent)', animation: 'dm-pulse 1.2s ease-in-out infinite', flexShrink: 0 }}>●</span>
                ) : noArgs ? (
                  <span style={{ fontSize: '0.55rem', color: 'var(--dm-text-lo)', flexShrink: 0 }}>▶</span>
                ) : (
                  <span style={{ fontSize: '0.55rem', color: 'var(--dm-text-lo)', flexShrink: 0 }}>{isExp ? '▲' : '▼'}</span>
                )}
              </button>

              {isExp && (
                <div style={{
                  padding: '0.4rem 0.55rem 0.5rem',
                  background: 'var(--dm-raised)',
                  borderLeft: `2px solid ${cat.color}`,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.35rem',
                }}>
                  {m.args.map(a => (
                    <div key={a.key}>
                      <label style={{ display: 'block', color: 'var(--dm-text-lo)', fontSize: '0.6rem', marginBottom: '2px' }}>
                        {a.label}{a.required ? <span style={{ color: 'var(--dm-red)' }}>*</span> : ''}
                      </label>
                      {a.type === 'textarea' ? (
                        <textarea
                          value={values[a.key] ?? ''}
                          onChange={e => setVal(a.key, e.target.value)}
                          placeholder={a.placeholder}
                          rows={2}
                          style={{ ...fieldStyle, resize: 'vertical', fontFamily: 'Consolas, monospace' }}
                        />
                      ) : a.type === 'select' ? (
                        <select
                          value={values[a.key] ?? a.default ?? ''}
                          onChange={e => setVal(a.key, e.target.value)}
                          className="dm-select"
                          style={fieldStyle}
                        >
                          {a.options!.map(o => <option key={o} value={o}>{o}</option>)}
                        </select>
                      ) : (
                        <input
                          type={a.type === 'number' ? 'number' : 'text'}
                          value={values[a.key] ?? a.default ?? ''}
                          onChange={e => setVal(a.key, e.target.value)}
                          placeholder={a.placeholder}
                          style={fieldStyle}
                        />
                      )}
                    </div>
                  ))}
                  <button
                    onClick={() => submitMethod(cat.type, m.method, m.args)}
                    style={{
                      marginTop: '2px',
                      background: `${cat.color}1a`,
                      border: `1px solid ${cat.color}50`,
                      color: cat.color,
                      fontSize: '0.63rem',
                      padding: '0.22rem 0.6rem',
                      cursor: 'pointer',
                      fontFamily: 'inherit',
                      letterSpacing: '0.06em',
                      alignSelf: 'flex-start',
                    }}
                  >
                    Run ▶
                  </button>
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
