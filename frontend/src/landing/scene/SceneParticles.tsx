import React, { useMemo, useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface SceneParticlesProps {
  count?: number;
}

export const SceneParticles: React.FC<SceneParticlesProps> = ({ count = 280 }) => {
  const pointsRef = useRef<THREE.Points>(null);

  // Generate deterministic cyber particle positions and velocities
  const [positions, colors] = useMemo(() => {
    const pos = new Float32Array(count * 3);
    const col = new Float32Array(count * 3);
    const cyan = new THREE.Color('#00f0ff');
    const deepBlue = new THREE.Color('#0284c7');
    const crimson = new THREE.Color('#ff1744');

    for (let i = 0; i < count; i++) {
      // Cylindrical distribution around the center platform
      const radius = 2.5 + Math.random() * 6.5;
      const theta = Math.random() * Math.PI * 2;
      const y = (Math.random() - 0.4) * 8;

      pos[i * 3] = radius * Math.cos(theta);
      pos[i * 3 + 1] = y;
      pos[i * 3 + 2] = radius * Math.sin(theta);

      // 80% cyan/blue cyber particles, 20% crimson threat particles
      const isThreat = Math.random() < 0.2;
      const c = isThreat ? crimson : (Math.random() > 0.5 ? cyan : deepBlue);
      col[i * 3] = c.r;
      col[i * 3 + 1] = c.g;
      col[i * 3 + 2] = c.b;
    }

    return [pos, col];
  }, [count]);

  useFrame((state, delta) => {
    if (!pointsRef.current) return;
    const geometry = pointsRef.current.geometry;
    const posAttr = geometry.attributes.position as THREE.BufferAttribute;
    const array = posAttr.array as Float32Array;

    // Slowly float upwards like digital telemetry streams
    for (let i = 0; i < count; i++) {
      array[i * 3 + 1] += delta * 0.35;
      if (array[i * 3 + 1] > 4.5) {
        array[i * 3 + 1] = -3.5;
      }
    }
    posAttr.needsUpdate = true;

    // Slow orbital rotation
    pointsRef.current.rotation.y += delta * 0.08;
  });

  return (
    <points ref={pointsRef}>
      <bufferGeometry>
        <bufferAttribute
          attach="attributes-position"
          args={[positions, 3]}
        />
        <bufferAttribute
          attach="attributes-color"
          args={[colors, 3]}
        />
      </bufferGeometry>
      <pointsMaterial
        size={0.065}
        vertexColors
        transparent
        opacity={0.75}
        blending={THREE.AdditiveBlending}
        depthWrite={false}
      />
    </points>
  );
};

