import React, { useCallback, useEffect, useRef, useState } from 'react';
import { CinematicScene, type IntroStage } from './scene/CinematicScene';
import { LogoReveal } from './LogoReveal';
import { IntroOverlay } from './IntroOverlay';
import { WebGLFallback } from './WebGLFallback';
import { LandingNavbar } from './LandingNavbar';
import { LandingHero } from './LandingHero';
import { FeaturesSection } from './FeaturesSection';
import { InnovationsSection } from './InnovationsSection';
import { HowItWorksSection } from './HowItWorksSection';
import { AboutSection } from './AboutSection';
import { LandingFooter } from './LandingFooter';
import './landing.css';

interface LandingPageProps {
  onNavigateToApp: () => void;
}

// Lifecycle State Machine
export type AppLifecycle =
  | 'INTRO_PLAYING'
  | 'INTRO_COMPLETED'
  | 'LANDING_REVEALING'
  | 'PHONE_IDLE';

function checkWebGLSupport(): boolean {
  if (typeof window === 'undefined') return true;
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}

export const LandingPage: React.FC<LandingPageProps> = ({ onNavigateToApp }) => {
  // State Machine
  const [lifecycle, setLifecycle] = useState<AppLifecycle>('INTRO_PLAYING');
  const [introStage, setIntroStage] = useState<IntroStage>('cube');
  const [introProgress, setIntroProgress] = useState<number>(0);
  const [hasWebGL, setHasWebGL] = useState<boolean>(true);

  // Mouse coordinates for 3D parallax
  const [mouse, setMouse] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  const animFrameRef = useRef<number | null>(null);
  const startTimeRef = useRef<number | null>(null);

  // Mouse move listener
  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      setMouse({
        x: (e.clientX / window.innerWidth) * 2 - 1,
        y: (e.clientY / window.innerHeight) * 2 - 1,
      });
    };
    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    return () => window.removeEventListener('mousemove', handleMouseMove);
  }, []);

  // Reveal Main Landing Interface (Phase 2)
  const revealLandingPage = useCallback(() => {
    setLifecycle('PHONE_IDLE');
  }, []);

  // Skip Intro Handler
  const handleSkipIntro = useCallback(() => {
    if (animFrameRef.current) {
      cancelAnimationFrame(animFrameRef.current);
    }
    revealLandingPage();
  }, [revealLandingPage]);

  // Replay Intro Handler
  const handleReplayIntro = useCallback(() => {
    if (animFrameRef.current) {
      cancelAnimationFrame(animFrameRef.current);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
    setIntroStage('cube');
    setIntroProgress(0);
    setLifecycle('INTRO_PLAYING');
    startTimeRef.current = performance.now();
  }, []);

  // Check WebGL and Reduced Motion on mount
  useEffect(() => {
    const webglSupported = checkWebGLSupport();
    setHasWebGL(webglSupported);

    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const urlParams = typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
    const shouldSkip = urlParams?.get('skipIntro') === 'true' || urlParams?.get('preview') === 'hero';

    if (prefersReducedMotion || !webglSupported || shouldSkip) {
      handleSkipIntro();
      return;
    }

    // Begin 4.7s Phase 1 intro sequence
    startTimeRef.current = performance.now();

    const T1 = 1.3; // Scene 1: APK Security Cube (0.0 - 1.3s)
    const T2 = 2.8; // Scene 2: Holographic Analysis Cards (1.3 - 2.8s)
    const T3 = 4.0; // Scene 3: AI Cyber-Intelligence (2.8 - 4.0s)
    const T4 = 4.7; // Scene 4: Logo Reveal (4.0 - 4.7s)

    const tick = (now: number) => {
      if (!startTimeRef.current) return;
      const elapsed = (now - startTimeRef.current) / 1000;

      if (elapsed < T1) {
        setIntroStage('cube');
        setIntroProgress(elapsed / T1);
      } else if (elapsed < T2) {
        setIntroStage('analysis');
        setIntroProgress((elapsed - T1) / (T2 - T1));
      } else if (elapsed < T3) {
        setIntroStage('intelligence');
        setIntroProgress((elapsed - T2) / (T3 - T2));
      } else if (elapsed < T4) {
        setIntroStage('logo-reveal');
        setIntroProgress((elapsed - T3) / (T4 - T3));
      } else {
        // Intro complete: reveal Main Landing Interface
        revealLandingPage();
        return;
      }

      animFrameRef.current = requestAnimationFrame(tick);
    };

    animFrameRef.current = requestAnimationFrame(tick);

    return () => {
      if (animFrameRef.current) {
        cancelAnimationFrame(animFrameRef.current);
      }
    };
  }, [handleSkipIntro, revealLandingPage]);

  // Smooth hash scroll on landing reveal
  useEffect(() => {
    if (lifecycle !== 'INTRO_PLAYING' && typeof window !== 'undefined' && window.location.hash) {
      const id = window.location.hash.replace('#', '');
      const el = document.getElementById(id);
      if (el) {
        setTimeout(() => el.scrollIntoView({ behavior: 'auto' }), 50);
      }
    }
  }, [lifecycle]);

  const handleLogoRevealDone = useCallback(() => {
    revealLandingPage();
  }, [revealLandingPage]);

  const handleExploreCapabilities = useCallback(() => {
    const el = document.getElementById('features');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  }, []);

  const isIntroActive = lifecycle === 'INTRO_PLAYING';
  const showLandingContent = lifecycle !== 'INTRO_PLAYING';

  return (
    <div className="garud-landing-page">
      {/* PHASE 1: Cinematic Intro 3D Canvas (Active strictly during intro) */}
      {hasWebGL && isIntroActive && (
        <CinematicScene
          stage={introStage}
          stageProgress={introProgress}
        />
      )}

      {/* WebGL Fallback if unsupported */}
      {!hasWebGL && <WebGLFallback onNavigateToApp={onNavigateToApp} />}

      {/* Intro HUD Overlay with Skip Button & Stage Telemetry */}
      {isIntroActive && (
        <IntroOverlay
          stage={introStage}
          stageProgress={introProgress}
          onSkip={handleSkipIntro}
        />
      )}

      {/* Scene 4: Logo Reveal Transition */}
      <LogoReveal
        active={isIntroActive && introStage === 'logo-reveal'}
        onComplete={handleLogoRevealDone}
      />

      {/* PHASE 2 & 3: Main Landing Interface & Binary Android Smartphone */}
      <div
        className={`landing-interface-layer ${showLandingContent ? 'content-visible' : 'content-hidden'}`}
        style={{
          position: 'relative',
          zIndex: 20,
          opacity: showLandingContent ? 1 : 0,
          backgroundColor: showLandingContent ? '#050811' : 'transparent',
          transition: 'opacity 0.6s cubic-bezier(0.16, 1, 0.3, 1)',
          pointerEvents: showLandingContent ? 'auto' : 'none',
        }}
      >
        <LandingNavbar
          onNavigateToApp={onNavigateToApp}
          onReplayIntro={handleReplayIntro}
        />

        <main className="landing-content-layer">
          <LandingHero
            onNavigateToApp={onNavigateToApp}
            onExploreCapabilities={handleExploreCapabilities}
            mouse={mouse}
            isRevealing={showLandingContent}
          />

          <FeaturesSection />

          <InnovationsSection />

          <HowItWorksSection />

          <AboutSection onNavigateToApp={onNavigateToApp} />
        </main>

        <LandingFooter
          onNavigateToApp={onNavigateToApp}
          onReplayIntro={handleReplayIntro}
        />
      </div>
    </div>
  );
};
