import React, { useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface APKCubeProps {
  progress: number; // 0.0 to 1.0 (from 0 to 1.3s in intro)
  active: boolean;
  isIdle?: boolean;
}

export const APKCube: React.FC<APKCubeProps> = ({ progress, active, isIdle = false }) => {
  const cubeGroupRef = useRef<THREE.Group>(null);
  const innerCoreRef = useRef<THREE.Mesh>(null);
  const ringRef = useRef<THREE.Group>(null);

  useFrame((state) => {
    if (!cubeGroupRef.current) return;
    const t = state.clock.getElapsedTime();

    // Floating levitation
    cubeGroupRef.current.position.y = Math.sin(t * 1.5) * 0.12;

    // Smooth subtle continuous rotation
    cubeGroupRef.current.rotation.y = t * 0.45;
    cubeGroupRef.current.rotation.x = Math.sin(t * 0.8) * 0.08;

    if (innerCoreRef.current) {
      innerCoreRef.current.rotation.y = -t * 0.8;
      const mat = innerCoreRef.current.material as THREE.MeshStandardMaterial;
      if (mat) {
        mat.emissiveIntensity = 1.2 + Math.sin(t * 4) * 0.4;
      }
    }

    if (ringRef.current) {
      ringRef.current.rotation.z = t * 0.6;
      ringRef.current.rotation.x = Math.PI / 3 + Math.sin(t * 0.5) * 0.1;
    }
  });

  // Calculate transition transforms based on progress
  // At progress 1.0 (or isIdle), cube is fully formed and visible
  // If not active, gracefully hide
  const scale = active
    ? isIdle
      ? 1.0
      : Math.min(1.0, progress * 1.15)
    : 0.001;

  const opacity = active
    ? isIdle
      ? 1.0
      : Math.min(1.0, progress * 1.3)
    : 0;

  if (opacity <= 0.01) return null;

  return (
    <group ref={cubeGroupRef} scale={scale} position={[0, 0, 0]}>
      {/* Outer Cyber-Glass Security Cube */}
      <mesh>
        <boxGeometry args={[1.5, 1.5, 1.5]} />
        <meshPhysicalMaterial
          color="#00f0ff"
          transparent
          opacity={0.35 * opacity}
          roughness={0.1}
          metalness={0.2}
          transmission={0.85}
          ior={1.45}
          reflectivity={0.9}
          depthWrite={false}
        />
      </mesh>

      {/* Outer Glowing Wireframe Cage */}
      <lineSegments>
        <edgesGeometry args={[new THREE.BoxGeometry(1.52, 1.52, 1.52)]} />
        <lineBasicMaterial
          color="#00f0ff"
          transparent
          opacity={0.9 * opacity}
          linewidth={2}
        />
      </lineSegments>

      {/* Inner Sub-Cage with Beveled Corners */}
      <lineSegments>
        <edgesGeometry args={[new THREE.BoxGeometry(1.25, 1.25, 1.25)]} />
        <lineBasicMaterial
          color="#38bdf8"
          transparent
          opacity={0.55 * opacity}
        />
      </lineSegments>

      {/* Luminous APK Core (Octahedron/Core Specimen) */}
      <mesh ref={innerCoreRef}>
        <octahedronGeometry args={[0.55, 0]} />
        <meshStandardMaterial
          color="#00f0ff"
          emissive="#00f0ff"
          emissiveIntensity={1.5}
          roughness={0.2}
          metalness={0.8}
          transparent
          opacity={0.95 * opacity}
        />
      </mesh>

      {/* Orbiting Holographic Security Data Ring */}
      <group ref={ringRef}>
        <mesh>
          <torusGeometry args={[1.15, 0.018, 16, 64]} />
          <meshBasicMaterial
            color="#00f0ff"
            transparent
            opacity={0.65 * opacity}
          />
        </mesh>
        {/* Orbiting Satellite Data Nodes */}
        {[0, (2 * Math.PI) / 3, (4 * Math.PI) / 3].map((angle, i) => (
          <mesh
            key={`node-${i}`}
            position={[1.15 * Math.cos(angle), 1.15 * Math.sin(angle), 0]}
          >
            <sphereGeometry args={[0.045, 16, 16]} />
            <meshBasicMaterial color="#38bdf8" />
          </mesh>
        ))}
      </group>

      {/* Projected Hologram Marker Top */}
      <mesh position={[0, 0.95, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[0.2, 0.35, 32]} />
        <meshBasicMaterial
          color="#00f0ff"
          transparent
          opacity={0.7 * opacity}
          side={THREE.DoubleSide}
        />
      </mesh>
    </group>
  );
};
