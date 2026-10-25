import React from 'react';

interface RiskScoreGaugeProps {
  score: number | null | undefined;
  size?: number;
  label?: string;
}

export function RiskScoreGauge({ score, size = 130, label }: RiskScoreGaugeProps) {
  const isPending = score === null || score === undefined;
  const numScore = isPending ? 0 : Math.min(100, Math.max(0, score));

  const radius = (size - 24) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = isPending ? circumference : circumference - (numScore / 100) * circumference;

  const isMalicious = !isPending && numScore >= 80;
  const isSuspicious = !isPending && numScore >= 50 && numScore < 80;

  const color = isPending ? '#38bdf8' : isMalicious ? '#ef4444' : isSuspicious ? '#f59e0b' : '#00f0ff';
  const glow = isPending
    ? 'rgba(56, 189, 248, 0.2)'
    : isMalicious
    ? 'rgba(239, 68, 68, 0.4)'
    : isSuspicious
    ? 'rgba(245, 158, 11, 0.4)'
    : 'rgba(0, 240, 255, 0.4)';
  const statusText = label || (isPending ? 'Analyzing' : isMalicious ? 'Malicious' : isSuspicious ? 'Suspicious' : 'Low Risk');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', position: 'relative' }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <defs>
          <filter id="gauge-glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>
        {/* Track circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke="rgba(255, 255, 255, 0.08)"
          strokeWidth="8"
          fill="transparent"
        />
        {/* Progress circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          fill="transparent"
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          filter="url(#gauge-glow)"
          style={{ transition: 'stroke-dashoffset 0.8s ease' }}
        />
      </svg>
      {/* Center text */}
      <div
        style={{
          position: 'absolute',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          pointerEvents: 'none',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'baseline', gap: '2px' }}>
          <span style={{ fontSize: '26px', fontWeight: 800, color: color, textShadow: `0 0 12px ${glow}` }}>
            {isPending ? '--' : numScore}
          </span>
          <span style={{ fontSize: '12px', color: '#64748b', fontWeight: 600 }}>/100</span>
        </div>
        <span style={{ fontSize: '9px', fontWeight: 700, color: '#94a3b8', letterSpacing: '0.08em', marginTop: '2px' }}>
          RISK SCORE
        </span>
      </div>
      {/* Status Pill beneath */}
      <div
        style={{
          marginTop: '6px',
          padding: '3px 10px',
          borderRadius: '9999px',
          background: isMalicious
            ? 'rgba(239, 68, 68, 0.15)'
            : isSuspicious
            ? 'rgba(245, 158, 11, 0.15)'
            : 'rgba(0, 240, 255, 0.15)',
          border: `1px solid ${color}40`,
          color: color,
          fontSize: '11px',
          fontWeight: 700,
          display: 'flex',
          alignItems: 'center',
          gap: '5px',
        }}
      >
        <span style={{ width: '5px', height: '5px', borderRadius: '50%', background: color }} />
        {statusText}
      </div>
    </div>
  );
}

