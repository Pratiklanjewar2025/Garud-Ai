import React from 'react';

export interface PipelineStep {
  id: string;
  title: string;
  subtitle: string;
  status: 'completed' | 'active' | 'pending';
}

const defaultSteps: PipelineStep[] = [
  { id: 'intake', title: 'Intake', subtitle: 'Upload & Preprocess', status: 'completed' },
  { id: 'dynamic', title: 'Dynamic Analysis', subtitle: 'Behavior & Network', status: 'completed' },
  { id: 'static', title: 'Static Analysis', subtitle: 'Code & Permissions', status: 'completed' },
  { id: 'twin', title: 'Digital Twin', subtitle: 'Virtual Simulation', status: 'completed' },
  { id: 'intel', title: 'Threat Intel', subtitle: 'IOC & ATT&CK Match', status: 'completed' },
  { id: 'ai', title: 'AI Investigation', subtitle: 'Multi-Stage Analysis', status: 'completed' },
  { id: 'report', title: 'Report', subtitle: 'Findings & Export', status: 'completed' },
];

export function PipelineGraph({ steps = defaultSteps }: { steps?: PipelineStep[] }) {
  return (
    <div className="cyber-pipeline-flow">
      <div className="cyber-pipeline-line" />
      {steps.map((step, idx) => {
        const isDone = step.status === 'completed';
        const isActive = step.status === 'active';
        return (
          <div key={step.id} className="cyber-pipeline-step" title={`${step.title}: ${step.subtitle}`}>
            <div className={`cyber-step-node ${isDone ? 'completed' : isActive ? 'active' : ''}`}>
              {isDone ? (
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <polyline points="20 6 9 17 4 12" />
                </svg>
              ) : isActive ? (
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="8" />
                  <circle cx="12" cy="12" r="3" fill="#00f0ff" />
                </svg>
              ) : (
                <span style={{ fontSize: '13px', fontWeight: 700, opacity: 0.6 }}>{idx + 1}</span>
              )}
            </div>
            <span className="cyber-step-title">{step.title}</span>
            <span className="cyber-step-desc">{step.subtitle}</span>
          </div>
        );
      })}
    </div>
  );
}

