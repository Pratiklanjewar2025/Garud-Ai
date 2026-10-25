import React, { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface SceneLightingProps {
  stage: 'cube' | 'analysis' | 'intelligence' | 'logo-reveal';
}

export const SceneLighting: React.FC<SceneLightingProps> = ({ stage }) => {
  const pulseLightRef = useRef<THREE.PointLight>(null);

  useFrame((state) => {
    if (pulseLightRef.current) {
      const t = state.clock.getElapsedTime();
      // Subtle organic pulsing light
      pulseLightRef.current.intensity = 2.0 + Math.sin(t * 3) * 0.4;
    }
  });

  const isThreatAlert = stage === 'analysis' || stage === 'intelligence';

  return (
    <>
      {/* Deep atmospheric ambient fill */}
      <ambientLight color="#050c1e" intensity={0.8} />

      {/* Primary Key Light - Electric Cyan from top-front */}
      <directionalLight
        position={[5, 8, 5]}
        color="#00f0ff"
        intensity={ stage === 'logo-reveal' ? 2.2 : 2.8 }
      />

      {/* Secondary Fill Light - Deep Cyber Blue from side */}
      <directionalLight
        position={[-6, -2, 4]}
        color="#1a365d"
        intensity={1.4}
      />

      {/* Back Rim Light - Cool White/Cyan for crisp silhouette edge */}
      <directionalLight
        position={[0, 6, -6]}
        color="#38bdf8"
        intensity={1.6}
      />

      {/* Dynamic Central Core Point Light */}
      <pointLight
        ref={pulseLightRef}
        position={[0, 0, 1]}
        color="#00f0ff"
        distance={8}
        decay={2}
      />

      {/* Threat Indicator Rim Light - Crimson Red */}
      <pointLight
        position={[3, -1, 1]}
        color="#ff1744"
        intensity={isThreatAlert ? 2.4 : 0.6}
        distance={6}
        decay={2}
      />
    </>
  );
};

