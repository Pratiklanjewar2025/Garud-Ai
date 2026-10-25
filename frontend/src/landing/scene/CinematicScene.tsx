import React, { Suspense, useEffect, useRef } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import * as THREE from 'three';
import { SceneLighting } from './SceneLighting';
import { ProcessorPlatform } from './ProcessorPlatform';
import { APKCube } from './APKCube';
import { AnalysisPanels } from './AnalysisPanels';
import { AIIntelligenceCore } from './AIIntelligenceCore';
import { SceneParticles } from './SceneParticles';

export type IntroStage = 'cube' | 'analysis' | 'intelligence' | 'logo-reveal';

interface CinematicSceneProps {
  stage: IntroStage;
  stageProgress: number; // 0.0 to 1.0 within the active stage
}

// Cinematic Intro Camera Rig
const CameraRig: React.FC<{ stage: IntroStage }> = ({ stage }) => {
  const { camera } = useThree();
  const targetPos = useRef(new THREE.Vector3(0, 0.5, 4.6));
  const targetLookAt = useRef(new THREE.Vector3(0, 0, 0));

  useFrame((_, delta) => {
    if (stage === 'cube') {
      // Scene 1: Smooth swoop from slightly above down into close inspection
      targetPos.current.set(0, 0.4, 4.4);
      targetLookAt.current.set(0, 0, 0);
    } else if (stage === 'analysis') {
      // Scene 2: Wider view to accommodate the 5 fanned-out panels
      targetPos.current.set(0, 0.6, 5.2);
      targetLookAt.current.set(0, 0.1, 0);
    } else if (stage === 'intelligence') {
      // Scene 3: Slightly elevated dramatic angle for the neural AI core
      targetPos.current.set(0, 0.8, 5.0);
      targetLookAt.current.set(0, 0, 0);
    } else {
      // Scene 4 / Logo Reveal: Calm centered perspective behind logo
      targetPos.current.set(0, 0.3, 4.8);
      targetLookAt.current.set(0, 0, 0);
    }

    camera.position.lerp(targetPos.current, Math.min(1.0, 4.0 * delta));
    camera.lookAt(targetLookAt.current);
  });

  return null;
};

// Cinematic Intro Scene Content
const SceneContent: React.FC<{ stage: IntroStage; stageProgress: number }> = ({
  stage,
  stageProgress,
}) => {
  return (
    <>
      <CameraRig stage={stage} />
      <SceneLighting stage={stage} />
      <SceneParticles count={260} />

      {/* Processor Platform Foundation */}
      <ProcessorPlatform glowIntensity={1.0} />

      {/* Scene 1: APK Security Cube */}
      <APKCube
        progress={stage === 'cube' ? stageProgress : 1.0}
        active={stage === 'cube'}
        isIdle={false}
      />

      {/* Scene 2: Holographic Analysis Panels */}
      <AnalysisPanels
        progress={stage === 'analysis' ? stageProgress : 0}
        active={stage === 'analysis'}
      />

      {/* Scene 3: AI Cyber-Intelligence Core */}
      <AIIntelligenceCore
        progress={stage === 'intelligence' ? stageProgress : 0}
        active={stage === 'intelligence'}
      />
    </>
  );
};

export const CinematicScene: React.FC<CinematicSceneProps> = ({
  stage,
  stageProgress,
}) => {
  return (
    <div
      className="cinematic-3d-canvas-container"
      style={{
        position: 'fixed',
        inset: 0,
        width: '100vw',
        height: '100vh',
        pointerEvents: 'none',
        zIndex: 1,
      }}
      aria-hidden="true"
    >
      <Canvas
        camera={{ position: [0, 0.5, 4.6], fov: 42 }}
        dpr={[1, 1.75]} // Optimized for laptop 60 FPS performance
        gl={{
          antialias: true,
          alpha: true,
          powerPreference: 'high-performance',
          toneMapping: THREE.ACESFilmicToneMapping,
          toneMappingExposure: 1.1,
        }}
      >
        <Suspense fallback={null}>
          <SceneContent
            stage={stage}
            stageProgress={stageProgress}
          />
        </Suspense>
      </Canvas>
    </div>
  );
};
