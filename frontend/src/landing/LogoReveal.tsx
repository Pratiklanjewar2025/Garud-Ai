import React, { useEffect, useRef } from 'react';
import gsap from 'gsap';
import garudLogo from '../assets/logo.png';

interface LogoRevealProps {
  onComplete: () => void;
  active: boolean;
}

export const LogoReveal: React.FC<LogoRevealProps> = ({ onComplete, active }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const logoImgRef = useRef<HTMLImageElement>(null);
  const badgeRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!active || !containerRef.current) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({
        onComplete: () => {
          // Smoothly hand off to hero section after brief settle
          setTimeout(onComplete, 400);
        },
      });

      // Sharp, unblurred reveal of the authentic logo
      tl.fromTo(
        logoImgRef.current,
        {
          opacity: 0,
          scale: 0.88,
        },
        {
          opacity: 1,
          scale: 1.0,
          duration: 0.75,
          ease: 'power3.out',
        }
      );

      tl.fromTo(
        badgeRef.current,
        {
          opacity: 0,
          y: 8,
        },
        {
          opacity: 1,
          y: 0,
          duration: 0.45,
          ease: 'power2.out',
        },
        '-=0.35'
      );
    }, containerRef);

    return () => ctx.revert();
  }, [active, onComplete]);

  if (!active) return null;

  return (
    <div
      ref={containerRef}
      className="logo-reveal-stage"
      style={{
        position: 'fixed',
        inset: 0,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 50,
        pointerEvents: 'none',
      }}
      aria-live="polite"
    >
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: '16px',
        }}
      >
        <img
          ref={logoImgRef}
          src={garudLogo}
          alt="GARUD-AI"
          style={{
            maxWidth: '360px',
            width: '85vw',
            height: 'auto',
            objectFit: 'contain',
            filter: 'drop-shadow(0 0 35px rgba(0, 240, 255, 0.45))',
          }}
        />
        <div
          ref={badgeRef}
          style={{
            fontFamily: 'Consolas, "JetBrains Mono", monospace',
            fontSize: '0.85rem',
            letterSpacing: '0.22em',
            textTransform: 'uppercase',
            color: '#00f0ff',
            fontWeight: 700,
            textShadow: '0 0 12px rgba(0, 240, 255, 0.6)',
            padding: '4px 14px',
            border: '1px solid rgba(0, 240, 255, 0.35)',
            borderRadius: '9999px',
            background: 'rgba(5, 12, 28, 0.65)',
            backdropFilter: 'blur(8px)',
          }}
        >
          AUTONOMOUS FORENSIC REASONING
        </div>
      </div>
    </div>
  );
};
