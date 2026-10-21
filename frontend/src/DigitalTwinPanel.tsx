import React, { useState } from 'react';
import type { UIGraphView, UIReplayView, UIStateView, UITransitionView } from './contracts';

interface DigitalTwinPanelProps {
  graph: UIGraphView | null;
  replay: UIReplayView | null;
  busy: boolean;
  onQueueExploration: () => void;
  openEvidence: (id: string) => void;
}

export default function DigitalTwinPanel({
  graph,
  replay,
  busy,
  onQueueExploration,
  openEvidence,
}: DigitalTwinPanelProps) {
  const [subTab, setSubTab] = useState<'graph' | 'replay' | 'list'>('graph');
  const [selectedStateId, setSelectedStateId] = useState<string | null>(null);
  const [activeStepIndex, setActiveStepIndex] = useState<number>(0);
  const [search, setSearch] = useState('');

  const states = graph?.states || [];
  const transitions = graph?.transitions || [];
  const selectedState = states.find(s => s.id === selectedStateId) || states[0] || null;

  const filteredStates = states.filter(s =>
    `${s.activity} ${s.role} ${s.state_hash}`.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="digital-twin-panel">
      {/* Overview Banner */}
      <div className={`twin-banner ${graph?.status === 'unsupported' ? 'unavailable' : ''}`} role="status">
        <div>
          <div className="eyebrow">APK DIGITAL TWIN · USP2 SIMULATION ENGINE</div>
          <h2>UI State Transition & Replay</h2>
          <p>
            {graph?.reason ||
              'Explore model-guided UI navigation states, simulated interaction traces, and linked behavioral evidence.'}
          </p>
        </div>
        <div className="twin-banner-actions">
          <button
            type="button"
            className="phase-action"
            disabled={busy || graph?.status === 'running'}
            onClick={onQueueExploration}
          >
            {graph?.status === 'running' ? 'Exploring…' : 'Queue UI exploration'}
          </button>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="twin-metrics">
        <div>
          <span>Visited Screens</span>
          <strong>{graph?.screens_visited || 0}</strong>
        </div>
        <div>
          <span>Total Activities</span>
          <strong>{graph?.screens_attempted || 0}</strong>
        </div>
        <div>
          <span>State Transitions</span>
          <strong>{graph?.transitions_count || 0}</strong>
        </div>
        <div>
          <span>Activity Coverage</span>
          <strong>{graph?.coverage?.coverage_percentage ?? 0}%</strong>
        </div>
      </div>

      {/* Coverage Gaps & Warnings */}
      {!!graph?.gaps?.length && (
        <div className="coverage">
          <strong>Digital Twin Coverage Notes & Gaps</strong>
          <ul>
            {graph.gaps.map((gap, idx) => (
              <li key={idx}>{gap}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Controls & Sub-tabs */}
      <div className="runtime-controls">
        <div role="tablist" aria-label="Digital Twin Views">
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'graph'}
            className={subTab === 'graph' ? 'active' : ''}
            onClick={() => setSubTab('graph')}
          >
            State Graph
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'replay'}
            className={subTab === 'replay' ? 'active' : ''}
            onClick={() => setSubTab('replay')}
          >
            Interaction Replay ({replay?.steps_count || 0})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'list'}
            className={subTab === 'list' ? 'active' : ''}
            onClick={() => setSubTab('list')}
          >
            Accessible View
          </button>
        </div>
        <label>
          Filter states
          <input
            type="search"
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search activity or role…"
          />
        </label>
      </div>

      {/* Sub-tab 1: State Graph */}
      {subTab === 'graph' && (
        <div className="twin-workspace-grid">
          {/* Graph Nodes */}
          <div className="twin-graph-canvas" role="region" aria-label="Interactive State Graph">
            {filteredStates.length ? (
              <div className="state-flow-nodes">
                {filteredStates.map((st, idx) => {
                  const isSelected = selectedState?.id === st.id;
                  const outgoing = transitions.filter(t => t.source_state_id === st.id);
                  return (
                    <div key={st.id} className="state-node-wrapper">
                      <button
                        type="button"
                        className={`state-node-card ${isSelected ? 'selected' : ''}`}
                        onClick={() => setSelectedStateId(st.id)}
                      >
                        <div className="state-node-header">
                          <span className={`role-badge ${st.role}`}>{st.role}</span>
                          {st.is_launcher && <span className="launcher-badge">MAIN</span>}
                          {st.is_exported && <span className="exported-badge">EXPORTED</span>}
                        </div>
                        <strong className="mono wrap activity-title">{st.activity.split('.').pop()}</strong>
                        <small className="mono text-muted">{st.activity}</small>
                        <div className="state-node-metrics">
                          <span>{st.structure_summary?.total_elements || 0} controls</span>
                          <span>{st.structure_summary?.clickable_elements || 0} clickable</span>
                        </div>
                        {st.structure_summary?.has_sensitive_inputs && (
                          <span className="sensitive-tag">Sensitive Input Detected</span>
                        )}
                        {!!st.structure_summary?.guards?.length && (
                          <div className="guards-list">
                            {st.structure_summary.guards.map((g, gi) => (
                              <span key={gi} className="guard-chip">
                                ⚠ {g}
                              </span>
                            ))}
                          </div>
                        )}
                      </button>

                      {/* Directional Transition Connector */}
                      {outgoing.length > 0 && (
                        <div className="transition-connector">
                          <span className="connector-line"></span>
                          <span className="connector-arrow">▶</span>
                          <span className="connector-label">
                            {outgoing[0].action?.action_type || 'action'}
                            {outgoing[0].action?.target_text ? `: "${outgoing[0].action.target_text}"` : ''}
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="empty" role="status">
                No UI states match filter or no exploration performed.
              </div>
            )}
          </div>

          {/* State Inspector Drawer */}
          {selectedState && (
            <aside className="twin-inspector-drawer">
              <div className="drawer-header">
                <div>
                  <div className="eyebrow">STATE INSPECTOR</div>
                  <h3>{selectedState.activity.split('.').pop()}</h3>
                </div>
                <span className={`kind ${selectedState.coverage_status}`}>{selectedState.role}</span>
              </div>

              <div className="state-detail-props">
                <div>
                  <span>Activity</span>
                  <strong className="mono wrap">{selectedState.activity}</strong>
                </div>
                <div>
                  <span>State Hash</span>
                  <strong className="mono wrap">{selectedState.state_hash.slice(0, 16)}…</strong>
                </div>
                <div>
                  <span>Captured At</span>
                  <small>{new Date(selectedState.captured_at).toLocaleString()}</small>
                </div>
              </div>

              {selectedState.screenshot_evidence_id && (
                <div className="evidence-link-section">
                  <button
                    type="button"
                    className="evidence-link"
                    onClick={() => openEvidence(selectedState.screenshot_evidence_id!)}
                  >
                    View Screen Screenshot ({selectedState.screenshot_evidence_id.slice(0, 8)})
                  </button>
                </div>
              )}

              {/* Elements Hierarchy */}
              <div className="elements-section">
                <h4>Normalized Controls ({selectedState.elements?.length || 0})</h4>
                <div className="record-list mini-elements-list">
                  {selectedState.elements?.map((el, ei) => (
                    <div key={ei} className="record mini-element">
                      <div className="element-line">
                        <strong className="mono wrap">{el.resource_id || el.class_name.split('.').pop()}</strong>
                        {el.sensitive && <span className="sensitive-tag">REDACTED</span>}
                      </div>
                      <small className="mono text-muted">{el.class_name}</small>
                      {el.text && <small className="element-text">Text: "{el.text}"</small>}
                      {el.content_desc && <small>Desc: "{el.content_desc}"</small>}
                      <small className="mono text-muted">
                        Bounds: [{el.bounds?.join(', ')}] {el.clickable ? '· Clickable' : ''}{' '}
                        {el.editable ? '· Editable' : ''}
                      </small>
                    </div>
                  ))}
                </div>
              </div>
            </aside>
          )}
        </div>
      )}

      {/* Sub-tab 2: Replay Flow */}
      {subTab === 'replay' && (
        <div className="twin-replay-view">
          <div className="replay-header">
            <div>
              <h3>Interaction Trace Replay</h3>
              <p>
                Reproducible: <strong>{replay?.reproducible ? 'Verified' : 'Diverged / Incomplete'}</strong> · Total
                Steps: <strong>{replay?.steps_count || 0}</strong>
              </p>
            </div>
            {replay?.steps && replay.steps.length > 0 && (
              <div className="replay-controls">
                <button
                  type="button"
                  disabled={activeStepIndex <= 0}
                  onClick={() => setActiveStepIndex(i => Math.max(0, i - 1))}
                >
                  ◀ Prev
                </button>
                <span>
                  Step {activeStepIndex + 1} of {replay.steps.length}
                </span>
                <button
                  type="button"
                  disabled={activeStepIndex >= replay.steps.length - 1}
                  onClick={() => setActiveStepIndex(i => Math.min(replay.steps.length - 1, i + 1))}
                >
                  Next ▶
                </button>
              </div>
            )}
          </div>

          {replay?.deviations && replay.deviations.length > 0 && (
            <div className="notice error inside">
              <strong>Playback Deviations:</strong>
              <ul>
                {replay.deviations.map((d, di) => (
                  <li key={di}>{d}</li>
                ))}
              </ul>
            </div>
          )}

          {replay?.steps && replay.steps.length > 0 ? (
            <ol className="replay-step-list">
              {replay.steps.map((st, si) => {
                const isActive = si === activeStepIndex;
                return (
                  <li
                    key={st.step_no}
                    className={`replay-step-card ${isActive ? 'active-step' : ''}`}
                    onClick={() => setActiveStepIndex(si)}
                  >
                    <div className="step-number">Step {st.step_no}</div>
                    <div className="step-body">
                      <div className="step-action-line">
                        <span className="kind observed">{st.action.type.toUpperCase()}</span>
                        <strong>{st.action.target_resource_id || st.source_activity}</strong>
                        {st.action.target_text && <span>Target: "{st.action.target_text}"</span>}
                        {st.action.value_redacted && <span className="sensitive-tag">Input Redacted</span>}
                      </div>
                      <div className="step-transition-path">
                        <small className="mono">{st.source_activity} ➔ {st.target_activity}</small>
                      </div>
                    </div>
                  </li>
                );
              })}
            </ol>
          ) : (
            <div className="empty" role="status">
              No interaction replay steps recorded for this run.
            </div>
          )}
        </div>
      )}

      {/* Sub-tab 3: Accessible List */}
      {subTab === 'list' && (
        <div className="accessible-twin-view">
          <h3>Declared UI States ({states.length})</h3>
          <div className="record-list">
            {states.map(s => (
              <div key={s.id} className="record">
                <span className="kind static">{s.role}</span>
                <strong className="mono wrap">{s.activity}</strong>
                <small className="mono">Hash: {s.state_hash}</small>
                <small>
                  Controls: {s.structure_summary?.total_elements || 0} · Clickable:{' '}
                  {s.structure_summary?.clickable_elements || 0} · Sensitive:{' '}
                  {s.structure_summary?.sensitive_fields || 0}
                </small>
                {!!s.structure_summary?.guards?.length && (
                  <small>Guards: {s.structure_summary.guards.join(', ')}</small>
                )}
              </div>
            ))}
          </div>

          <h3 style={{ marginTop: '1.5rem' }}>Action Transitions ({transitions.length})</h3>
          <div className="record-list">
            {transitions.map(t => {
              const src = states.find(s => s.id === t.source_state_id);
              const dst = states.find(s => s.id === t.target_state_id);
              return (
                <div key={t.id} className="record">
                  <span className="kind observed">{t.action?.action_type || 'transition'}</span>
                  <strong>
                    {src?.activity.split('.').pop() || 'State'} ➔ {dst?.activity.split('.').pop() || 'State'}
                  </strong>
                  <small>
                    Target: {t.action?.target_resource_id || 'none'} {t.action?.target_text ? `("${t.action.target_text}")` : ''}
                  </small>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

