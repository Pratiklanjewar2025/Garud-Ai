import React, { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface ProcessorPlatformProps {
  glowIntensity?: number;
}

export const ProcessorPlatform: React.FC<ProcessorPlatformProps> = ({ glowIntensity = 1.0 }) => {
  const glowRingRef = useRef<THREE.Mesh>(null);
  const circuitRef = useRef<THREE.Group>(null);

  useFrame((state) => {
    const t = state.clock.getElapsedTime();
    if (glowRingRef.current) {
      const mat = glowRingRef.current.material as THREE.MeshBasicMaterial;
      if (mat) {
        mat.opacity = 0.6 + Math.sin(t * 2) * 0.25;
      }
    }
    if (circuitRef.current) {
      circuitRef.current.rotation.y = t * 0.05;
    }
  });

  return (
    <group position={[0, -1.6, 0]}>
      {/* Tier 1: Heavy Substrate Base (Dark Titanium) */}
      <mesh position={[0, -0.35, 0]}>
        <boxGeometry args={[4.8, 0.4, 4.8]} />
        <meshStandardMaterial
          color="#080d1a"
          roughness={0.35}
          metalness={0.85}
        />
      </mesh>

      {/* Tier 1 Beveled Border with subtle cyan edge */}
      <mesh position={[0, -0.14, 0]}>
        <boxGeometry args={[4.6, 0.05, 4.6]} />
        <meshStandardMaterial
          color="#0b1528"
          roughness={0.2}
          metalness={0.9}
        />
      </mesh>

      {/* Tier 2: Stepped Core Platform */}
      <mesh position={[0, -0.05, 0]}>
        <boxGeometry args={[3.8, 0.18, 3.8]} />
        <meshStandardMaterial
          color="#0e1726"
          roughness={0.3}
          metalness={0.8}
        />
      </mesh>

      {/* Tier 3: Processor Die Mount */}
      <mesh position={[0, 0.08, 0]}>
        <boxGeometry args={[2.8, 0.1, 2.8]} />
        <meshStandardMaterial
          color="#050811"
          roughness={0.15}
          metalness={0.95}
        />
      </mesh>

      {/* Neon Perimeter Circuit Ring */}
      <mesh ref={glowRingRef} position={[0, 0.14, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[1.35, 1.42, 64]} />
        <meshBasicMaterial
          color="#00f0ff"
          transparent
          opacity={0.85}
          side={THREE.DoubleSide}
        />
      </mesh>

      {/* Inner Square Emissive Border */}
      <mesh position={[0, 0.14, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[0.95, 1.0, 4]} />
        <meshBasicMaterial
          color="#38bdf8"
          transparent
          opacity={0.7}
          side={THREE.DoubleSide}
        />
      </mesh>

      {/* Radiating Bus Lines / Circuit traces */}
      <group ref={circuitRef} position={[0, 0.141, 0]}>
        {[-1.8, -1.2, -0.6, 0.6, 1.2, 1.8].map((offset, i) => (
          <React.Fragment key={`bus-${i}`}>
            {/* X-axis bus lines */}
            <mesh position={[offset, 0, 0]} rotation={[-Math.PI / 2, 0, 0]}>
              <planeGeometry args={[0.04, 3.4]} />
              <meshBasicMaterial
                color="#00f0ff"
                transparent
                opacity={0.35 * glowIntensity}
              />
            </mesh>
            {/* Z-axis bus lines */}
            <mesh position={[0, 0, offset]} rotation={[-Math.PI / 2, 0, Math.PI / 2]}>
              <planeGeometry args={[0.04, 3.4]} />
              <meshBasicMaterial
                color="#00f0ff"
                transparent
                opacity={0.35 * glowIntensity}
              />
            </mesh>
          </React.Fragment>
        ))}
      </group>
    </group>
  );
};

