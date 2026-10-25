import React, { useEffect, useRef, useState } from 'react';

export const HeroBinaryMobile: React.FC = () => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const lastTimeRef = useRef<number>(-1);
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(false);

  // Accessibility: Check for prefers-reduced-motion
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    setPrefersReducedMotion(mediaQuery.matches);

    const handler = (e: MediaQueryListEvent) => setPrefersReducedMotion(e.matches);
    mediaQuery.addEventListener('change', handler);
    return () => mediaQuery.removeEventListener('change', handler);
  }, []);

  // Ensure seamless, muted autoplay on mount & retry on canplay
  useEffect(() => {
    const video = videoRef.current;
    if (!video || prefersReducedMotion) return;

    video.defaultMuted = true;
    video.muted = true;

    const playVideo = () => {
      const playPromise = video.play();
      if (playPromise !== undefined) {
        playPromise.catch(() => {
          // Autoplay policy fallback
        });
      }
    };

    playVideo();
    video.addEventListener('canplay', playVideo);
    return () => video.removeEventListener('canplay', playVideo);
  }, [prefersReducedMotion]);

  // Real-time Luma-Key Canvas Pipeline:
  // 1. Converts black background pixels to true alpha transparency (a=0).
  // 2. Zero-footprint removal of baked-in Gemini watermark.
  // 3. Perfect blending with #050811 page background without dark borders or rectangles.
  useEffect(() => {
    if (prefersReducedMotion) return;
    const canvas = canvasRef.current;
    const video = videoRef.current;
    if (!canvas || !video) return;

    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return;

    const W = 540;
    const H = 960;
    canvas.width = W;
    canvas.height = H;

    // Draw initial transparent poster immediately so no flicker occurs
    const poster = new Image();
    poster.src = '/videos/garud-ai-binary-mobile-poster.webp';
    poster.onload = () => {
      if (video.readyState < 2) {
        ctx.clearRect(0, 0, W, H);
        ctx.drawImage(poster, 0, 0, W, H);
      }
    };

    let animId: number;
    const render = () => {
      if (video.readyState >= 2 && video.currentTime !== lastTimeRef.current) {
        lastTimeRef.current = video.currentTime;

        ctx.drawImage(video, 0, 0, W, H);

        const imgData = ctx.getImageData(0, 0, W, H);
        const d = imgData.data;
        const total = d.length;

        // Fast luma-key: convert near-black pixels to alpha transparency
        for (let i = 0; i < total; i += 4) {
          const r = d[i];
          const g = d[i + 1];
          const b = d[i + 2];
          const maxC = r > g ? (r > b ? r : b) : (g > b ? g : b);

          if (maxC < 7) {
            d[i + 3] = 0;
          } else if (maxC < 32) {
            d[i + 3] = ((maxC - 7) * 10.2) | 0;
          }
        }

        // Zero out watermark region (x: 420..485, y: 840..905 in 540x960)
        const wmX1 = 420;
        const wmX2 = 485;
        const wmY1 = 840;
        const wmY2 = 905;
        for (let y = wmY1; y <= wmY2; y++) {
          const rowOffset = y * W * 4;
          for (let x = wmX1; x <= wmX2; x++) {
            const idx = rowOffset + x * 4;
            d[idx + 3] = 0; // Alpha 0
          }
        }

        ctx.putImageData(imgData, 0, 0);
      } else if (video.readyState < 2 && poster.complete && poster.naturalWidth > 0) {
        ctx.clearRect(0, 0, W, H);
        ctx.drawImage(poster, 0, 0, W, H);
      }

      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(animId);
  }, [prefersReducedMotion]);

  // Premium interactive 3D mouse parallax tracking (direct DOM mutation, zero re-renders)
  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (prefersReducedMotion || !containerRef.current) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * 2 - 1; // -1 to 1
    const y = ((e.clientY - rect.top) / rect.height) * 2 - 1; // -1 to 1
    containerRef.current.style.setProperty('--tilt-x', `${(x * 3.8).toFixed(2)}deg`);
    containerRef.current.style.setProperty('--tilt-y', `${(-y * 3.8).toFixed(2)}deg`);
  };

  const handleMouseLeave = () => {
    if (!containerRef.current) return;
    containerRef.current.style.setProperty('--tilt-x', '0deg');
    containerRef.current.style.setProperty('--tilt-y', '0deg');
  };

  return (
    <div
      className="hero-mobile-specimen-wrapper"
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
    >
      <div
        ref={containerRef}
        className="hero-binary-mobile-container"
        aria-label="GARUD-AI 3D Binary Smartphone APK Analysis Specimen"
      >
        {/* Holographic Ambient Backlight */}
        <div className="hero-mobile-ambient-glow" aria-hidden="true" />

        {/* Cybernetic Pedestal Ring Reflection */}
        <div className="hero-mobile-pedestal" aria-hidden="true" />

        {/* Driver video (positioned offscreen to maintain active hardware decoding) */}
        <video
          ref={videoRef}
          src="/videos/garud-ai-binary-mobile.mp4"
          poster="/videos/garud-ai-binary-mobile-poster.webp"
          style={{
            position: 'absolute',
            width: '1px',
            height: '1px',
            opacity: 0.001,
            pointerEvents: 'none',
          }}
          autoPlay
          loop
          muted
          playsInline
          preload="auto"
          disablePictureInPicture
          controls={false}
          aria-hidden="true"
        />

        {prefersReducedMotion ? (
          /* Reduced Motion Fallback: Crisp static transparent poster */
          <img
            src="/videos/garud-ai-binary-mobile-poster.webp"
            alt="GARUD-AI Binary Smartphone APK Analysis Hologram"
            className="hero-binary-mobile-visual"
            loading="eager"
          />
        ) : (
          /* Canvas Renderer: Real-time luma-keyed transparent video rendering */
          <canvas
            ref={canvasRef}
            className="hero-binary-mobile-visual"
            aria-label="Looping 3D binary smartphone malware analysis simulation"
          />
        )}
      </div>

      {/* Crisp Specimen Telemetry HUD Tag */}
      <div className="hero-mobile-hud-tag" aria-hidden="true">
        <span className="hud-tag-pulse" />
        <span className="hud-tag-text">LIVE SPECIMEN // APK-4701</span>
      </div>
    </div>
  );
};
