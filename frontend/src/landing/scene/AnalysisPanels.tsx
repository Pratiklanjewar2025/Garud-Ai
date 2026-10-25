import React, { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import { Html } from '@react-three/drei';
import * as THREE from 'three';

interface AnalysisPanelsProps {
  progress: number; // 0.0 to 1.0 within Scene 2 (1.3s to 2.8s)
  active: boolean;
}

interface PanelData {
  id: string;
  title: string;
  type: string;
  lines: string[];
  isThreat?: boolean;
  status: string;
  offsetZ: number;
  offsetX: number;
}

const PANELS: PanelData[] = [
  {
    id: 'p1',
    title: 'MANIFEST AUDIT',
    type: 'AndroidManifest.xml',
    lines: ['pkg: com.threat.dropper', 'targetSdk: 34', 'components: 18 (4 hidden)'],
    status: 'PARSED',
    offsetZ: -1.2,
    offsetX: -1.4,
  },
  {
    id: 'p2',
    title: 'PERMISSIONS MATRIX',
    type: 'Security Decl',
    lines: ['SEND_SMS [CRITICAL]', 'SYSTEM_ALERT_WINDOW', 'BIND_ACCESSIBILITY'],
    status: 'FLAGGED',
    offsetZ: -0.6,
    offsetX: -0.7,
  },
  {
    id: 'p3',
    title: 'DEX BYTECODE',
    type: 'JADX Engine',
    lines: ['DexClassLoader invoke', 'Reflection payload hooked', 'Anti-emulator checks'],
    status: 'OBFUSCATED',
    offsetZ: 0.0,
    offsetX: 0.0,
  },
  {
    id: 'p4',
    title: 'NETWORK & IOC',
    type: 'Telemetry Intercept',
    lines: ['C2: 185.220.101.5:443', 'DNS beacon: sync.bot', 'Protocol: Encrypted TLS'],
    status: 'SUSPICIOUS',
    offsetZ: 0.6,
    offsetX: 0.7,
  },
  {
    id: 'p5',
    title: 'THREAT DETECTED',
    type: 'ATT&CK Correlation',
    lines: ['T1407: Overlay Attack', 'T1437: Dynamic Code', 'RISK VERDICT: 96 / 100'],
    isThreat: true,
    status: 'MALICIOUS',
    offsetZ: 1.2,
    offsetX: 1.4,
  },
];

export const AnalysisPanels: React.FC<AnalysisPanelsProps> = ({ progress, active }) => {
  const groupRef = useRef<THREE.Group>(null);
  const scanLaserRef = useRef<THREE.Mesh>(null);

  useFrame((state) => {
    const t = state.clock.getElapsedTime();
    if (scanLaserRef.current) {
      // Laser sweeps vertically back and forth
      scanLaserRef.current.position.y = Math.sin(t * 3.5) * 0.9;
    }
  });

  if (!active) return null;

  // Staggered fan-out animation
  const animProgress = Math.min(1.0, Math.max(0.0, progress));
  const opacity = Math.min(1.0, animProgress * 1.5);
  const spreadFactor = Math.min(1.0, animProgress * 1.2);

  return (
    <group ref={groupRef} position={[0, 0.2, 0]}>
      {/* Scanning Laser Beam */}
      <mesh ref={scanLaserRef} position={[0, 0, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <planeGeometry args={[4.2, 0.04]} />
        <meshBasicMaterial
          color="#00f0ff"
          transparent
          opacity={0.85 * opacity}
          side={THREE.DoubleSide}
        />
      </mesh>

      {/* 5 Holographic Analysis Panels */}
      {PANELS.map((panel, idx) => {
        // Compute position fanning out from cube center
        const xPos = panel.offsetX * spreadFactor * 1.15;
        const zPos = panel.offsetZ * spreadFactor * 1.25;
        const yPos = 0.1 * Math.sin(idx + spreadFactor * 2);
        const rotY = -Math.PI / 12 + idx * (Math.PI / 24);

        const cardColor = panel.isThreat ? '#ff1744' : '#00f0ff';
        const cardBgColor = panel.isThreat
          ? 'rgba(40, 5, 15, 0.88)'
          : 'rgba(5, 16, 32, 0.85)';
        const borderColor = panel.isThreat ? '#ff1744' : '#00f0ff';

        return (
          <group
            key={panel.id}
            position={[xPos, yPos, zPos]}
            rotation={[0, rotY, 0]}
          >
            {/* 3D Glass Card Backing */}
            <mesh>
              <boxGeometry args={[1.15, 1.45, 0.02]} />
              <meshPhysicalMaterial
                color={cardColor}
                transparent
                opacity={panel.isThreat ? 0.35 * opacity : 0.22 * opacity}
                roughness={0.15}
                metalness={0.3}
                transmission={0.8}
                ior={1.4}
                depthWrite={false}
              />
            </mesh>

            {/* Glowing Card Border */}
            <lineSegments>
              <edgesGeometry args={[new THREE.BoxGeometry(1.16, 1.46, 0.022)]} />
              <lineBasicMaterial
                color={borderColor}
                transparent
                opacity={0.85 * opacity}
                linewidth={2}
              />
            </lineSegments>

            {/* Razor-sharp HTML Text Overlay */}
            <Html
              transform
              occlude="blending"
              position={[0, 0, 0.02]}
              distanceFactor={2.8}
              style={{
                pointerEvents: 'none',
                opacity: opacity,
                transition: 'opacity 0.2s ease',
              }}
            >
              <div
                style={{
                  width: '180px',
                  padding: '10px 12px',
                  backgroundColor: cardBgColor,
                  border: `1px solid ${borderColor}`,
                  borderRadius: '6px',
                  boxShadow: panel.isThreat
                    ? '0 0 20px rgba(255, 23, 68, 0.45)'
                    : '0 0 15px rgba(0, 240, 255, 0.25)',
                  fontFamily: 'Consolas, monospace',
                  color: '#f8fafc',
                  userSelect: 'none',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    borderBottom: `1px solid ${panel.isThreat ? 'rgba(255, 23, 68, 0.4)' : 'rgba(0, 240, 255, 0.3)'}`,
                    paddingBottom: '4px',
                    marginBottom: '6px',
                  }}
                >
                  <span
                    style={{
                      fontSize: '9px',
                      fontWeight: 800,
                      color: panel.isThreat ? '#ff1744' : '#00f0ff',
                      letterSpacing: '0.08em',
                    }}
                  >
                    {panel.title}
                  </span>
                  <span
                    style={{
                      fontSize: '7.5px',
                      padding: '1px 4px',
                      borderRadius: '3px',
                      background: panel.isThreat ? '#ff1744' : 'rgba(0, 240, 255, 0.15)',
                      color: panel.isThreat ? '#fff' : '#38bdf8',
                      fontWeight: 700,
                    }}
                  >
                    {panel.status}
                  </span>
                </div>

                <div style={{ fontSize: '7.5px', color: '#94a3b8', marginBottom: '6px' }}>
                  {panel.type}
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                  {panel.lines.map((line, lIdx) => (
                    <div
                      key={lIdx}
                      style={{
                        fontSize: '7.5px',
                        lineHeight: '1.25',
                        color: panel.isThreat && lIdx === 2 ? '#ff5252' : '#cbd5e1',
                        fontWeight: panel.isThreat && lIdx === 2 ? 800 : 500,
                      }}
                    >
                      › {line}
                    </div>
                  ))}
                </div>
              </div>
            </Html>
          </group>
        );
      })}
    </group>
  );
};
