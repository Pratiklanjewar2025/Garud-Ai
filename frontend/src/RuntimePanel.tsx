import { useState } from 'react';
import type { RuntimeView } from './contracts';

const humanStatus = (value?: string) => (value || 'not_run').replaceAll('_', ' ');

export default function RuntimePanel({ value, busy, onQueue, openEvidence }: { value: RuntimeView | null; busy: boolean; onQueue: () => void; openEvidence: (id: string) => void }) {
  const [view, setView] = useState<'behavior' | 'network'>('behavior');
  const [query, setQuery] = useState('');
  const events = (value?.events || []).filter(item => `${item.event_type} ${item.source} ${JSON.stringify(item.payload)}`.toLowerCase().includes(query.toLowerCase()));
  const network = (value?.network || []).filter(item => `${item.protocol} ${item.dns_name || ''} ${item.destination_ip || ''}`.toLowerCase().includes(query.toLowerCase()));
  return <div className="runtime-panel">
    <div className={`runtime-banner ${value?.status === 'unsupported' ? 'unavailable' : ''}`} role="status">
      <div><div className="eyebrow">ISOLATED ANDROID RUNTIME</div><strong>Runtime analysis: {value?.status || 'loading'}</strong><p>{value?.reason || 'Observed telemetry is shown only after an isolated runner uploads verified evidence.'}</p></div>
      {value?.runner_available && value.status === 'unsupported' && <button className="phase-action" disabled={busy} onClick={onQueue}>Queue isolated run</button>}
    </div>
    {!value?.runner_available && <div className="coverage"><strong>Runner unavailable</strong><p>A separate Linux/KVM host with approved isolation is required. No APK has been executed by the core stack.</p></div>}
    <div className="runtime-metrics"><div><span>Install</span><strong>{humanStatus(value?.install_status)}</strong></div><div><span>Launch</span><strong>{humanStatus(value?.launch_status)}</strong></div><div><span>Behavior events</span><strong>{value?.events.length || 0}</strong></div><div><span>Network records</span><strong>{value?.network.length || 0}</strong></div></div>
    {!!Object.keys(value?.coverage || {}).length && <div className="runtime-coverage"><h3>Telemetry coverage</h3><div>{Object.entries(value?.coverage || {}).map(([name, state]) => <span key={name} className={`coverage-chip ${state}`}>{name.replaceAll('_', ' ')} · {state}</span>)}</div></div>}
    {!!value?.gaps.length && <div className="coverage"><strong>Runtime coverage gaps</strong><ul>{value.gaps.map((gap, index) => <li key={index}>{gap}</li>)}</ul></div>}
    <div className="runtime-controls"><div role="tablist" aria-label="Runtime observations"><button role="tab" aria-selected={view === 'behavior'} className={view === 'behavior' ? 'active' : ''} onClick={() => setView('behavior')}>Behavior timeline</button><button role="tab" aria-selected={view === 'network'} className={view === 'network' ? 'active' : ''} onClick={() => setView('network')}>Network metadata</button></div><label>Filter observations<input type="search" value={query} onChange={event => setQuery(event.target.value)} /></label></div>
    {view === 'behavior' ? events.length ? <ol className="runtime-timeline">{events.map(item => <li key={item.id}><time>{new Date(item.timestamp).toLocaleString()}</time><strong>{item.event_type}</strong><span>{item.source} · observed</span><small>{JSON.stringify(item.payload)}</small>{item.evidence_ids.map(id => <button key={id} className="evidence-link" onClick={() => openEvidence(id)}>View evidence {id.slice(0, 8)}</button>)}</li>)}</ol> : <div className="empty" role="status">No observed behavior records. This is not evidence of inactivity.</div> :
      network.length ? <div className="runtime-network" role="list">{network.map(item => <article className="record" role="listitem" key={item.id}><span className="kind observed">{item.protocol}</span><strong>{item.dns_name || item.destination_ip || 'Destination unknown'}</strong><small>{item.destination_ip || 'IP unknown'}:{item.destination_port ?? '?'} · {new Date(item.timestamp).toLocaleString()}</small><small>{Object.keys(item.http_metadata).length ? `${item.http_metadata.method || ''} ${item.http_metadata.path || ''}` : 'No HTTP plaintext observed'}</small>{item.evidence_ids.map(id => <button key={id} className="evidence-link" onClick={() => openEvidence(id)}>View packet evidence {id.slice(0, 8)}</button>)}</article>)}</div> : <div className="empty" role="status">No network records available. TLS content is never assumed decrypted.</div>}
  </div>;
}
