import React, { useMemo, useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface AIIntelligenceCoreProps {
  progress: number; // 0.0 to 1.0 within Scene 3 (2.8s to 4.0s)
  active: boolean;
}

export const AIIntelligenceCore: React.FC<AIIntelligenceCoreProps> = ({ progress, active }) => {
  const coreGroupRef = useRef<THREE.Group>(null);
  const ring1Ref = useRef<THREE.Mesh>(null);
  const ring2Ref = useRef<THREE.Mesh>(null);
  const ring3Ref = useRef<THREE.Mesh>(null);
  const icosahedronRef = useRef<THREE.Mesh>(null);

  // Pre-generate neural network node constellation
  const [nodePositions, linePositions] = useMemo(() => {
    const nodeCount = 28;
    const pos = new Float32Array(nodeCount * 3);
    const coords: THREE.Vector3[] = [];

    for (let i = 0; i < nodeCount; i++) {
      const radius = 1.6 + Math.random() * 0.9;
      const phi = Math.acos(-1 + (2 * i) / nodeCount);
      const theta = Math.sqrt(nodeCount * Math.PI) * phi;

      const x = radius * Math.cos(theta) * Math.sin(phi);
      const y = radius * Math.sin(theta) * Math.sin(phi);
      const z = radius * Math.cos(phi);

      pos[i * 3] = x;
      pos[i * 3 + 1] = y;
      pos[i * 3 + 2] = z;
      coords.push(new THREE.Vector3(x, y, z));
    }

    // Connect nearby pairs with lines
    const lines: number[] = [];
    for (let i = 0; i < coords.length; i++) {
      for (let j = i + 1; j < coords.length; j++) {
        if (coords[i].distanceTo(coords[j]) < 1.4) {
          lines.push(coords[i].x, coords[i].y, coords[i].z);
          lines.push(coords[j].x, coords[j].y, coords[j].z);
        }
      }
    }

    return [pos, new Float32Array(lines)];
  }, []);

  useFrame((state) => {
    const t = state.clock.getElapsedTime();

    if (coreGroupRef.current) {
      coreGroupRef.current.rotation.y = t * 0.25;
    }
    if (ring1Ref.current) {
      ring1Ref.current.rotation.z = t * 0.55;
      ring1Ref.current.rotation.x = Math.PI / 4 + Math.sin(t * 0.4) * 0.1;
    }
    if (ring2Ref.current) {
      ring2Ref.current.rotation.z = -t * 0.75;
      ring2Ref.current.rotation.y = Math.PI / 6 + Math.cos(t * 0.5) * 0.15;
    }
    if (ring3Ref.current) {
      ring3Ref.current.rotation.x = -t * 0.4;
      ring3Ref.current.rotation.y = t * 0.35;
    }
    if (icosahedronRef.current) {
      icosahedronRef.current.rotation.x = t * 0.6;
      icosahedronRef.current.rotation.y = t * 0.8;
      const mat = icosahedronRef.current.material as THREE.MeshStandardMaterial;
      if (mat) {
        mat.emissiveIntensity = 1.5 + Math.sin(t * 5) * 0.5;
      }
    }
  });

  if (!active) return null;

  const animProgress = Math.min(1.0, Math.max(0.0, progress));
  const scale = Math.min(1.0, animProgress * 1.25);
  const opacity = Math.min(1.0, animProgress * 1.5);

  return (
    <group ref={coreGroupRef} scale={scale} position={[0, 0, 0]}>
      {/* Central Luminous Neural Core (Icosahedron) */}
      <mesh ref={icosahedronRef}>
        <icosahedronGeometry args={[0.72, 1]} />
        <meshStandardMaterial
          color="#00f0ff"
          emissive="#00f0ff"
          emissiveIntensity={1.8}
          roughness={0.25}
          metalness={0.8}
          transparent
          opacity={0.9 * opacity}
        />
      </mesh>

      {/* Wireframe Hull around core */}
      <mesh>
        <icosahedronGeometry args={[0.82, 1]} />
        <meshBasicMaterial
          color="#38bdf8"
          wireframe
          transparent
          opacity={0.65 * opacity}
        />
      </mesh>

      {/* Intelligence Ring 1 - Cyan Primary Attunement */}
      <mesh ref={ring1Ref}>
        <torusGeometry args={[1.5, 0.02, 16, 80]} />
        <meshBasicMaterial
          color="#00f0ff"
          transparent
          opacity={0.85 * opacity}
        />
      </mesh>

      {/* Intelligence Ring 2 - Threat Perimeter Ring with Crimson Accent */}
      <mesh ref={ring2Ref}>
        <torusGeometry args={[1.9, 0.018, 16, 80]} />
        <meshBasicMaterial
          color="#ff1744"
          transparent
          opacity={0.75 * opacity}
        />
      </mesh>

      {/* Intelligence Ring 3 - Outer Orbital Telemetry Ring */}
      <mesh ref={ring3Ref}>
        <torusGeometry args={[2.3, 0.015, 16, 96]} />
        <meshBasicMaterial
          color="#0284c7"
          transparent
          opacity={0.55 * opacity}
        />
      </mesh>

      {/* Neural Constellation Points */}
      <points>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            args={[nodePositions, 3]}
          />
        </bufferGeometry>
        <pointsMaterial
          color="#00f0ff"
          size={0.08}
          transparent
          opacity={0.9 * opacity}
          blending={THREE.AdditiveBlending}
        />
      </points>

      {/* Neural Constellation Synapse Lines */}
      <lineSegments>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            args={[linePositions, 3]}
          />
        </bufferGeometry>
        <lineBasicMaterial
          color="#0284c7"
          transparent
          opacity={0.45 * opacity}
          blending={THREE.AdditiveBlending}
        />
      </lineSegments>
    </group>
  );
};
