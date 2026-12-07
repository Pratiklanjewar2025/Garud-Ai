import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { useRouter, Link } from '../routing/Router';
import garudLogo from '../assets/logo.png';
import { ShieldCheckIcon } from '../components/common/CyberIcons';

export function LoginPage() {
  const { login, isLoading, error } = useAuth();
  const { navigate } = useRouter();

  const [email, setEmail] = useState('vishveshpaturkar2006@gmail.com');
  const [password, setPassword] = useState('Password123!');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [loginError, setLoginError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    const success = await login(email, password);
    if (success) {
      navigate('/dashboard');
    } else {
      setLoginError(error || 'Invalid credentials. Please verify or use Quick Demo Sign In.');
    }
  };

  const handleQuickDemoAccess = async () => {
    // Automatically authenticate with default investigator credentials
    setLoginError(null);
    const success = await login('vishveshpaturkar2006@gmail.com', 'Password123!');
    if (success) {
      navigate('/dashboard');
    } else {
      setLoginError('Demo login failed. Ensure backend services are running.');
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        backgroundColor: '#040711',
        color: '#f8fafc',
        display: 'flex',
        flexDirection: 'column',
        position: 'relative',
        overflow: 'hidden',
        fontFamily: 'system-ui, -apple-system, sans-serif',
      }}
    >
      {/* Background Cyber Mesh */}
      <div className="cyber-grid-overlay" />
      <div
        style={{
          position: 'absolute',
          bottom: '-10%',
          left: '-5%',
          width: '700px',
          height: '700px',
          background: 'radial-gradient(circle, rgba(0, 240, 255, 0.12) 0%, rgba(2, 132, 199, 0.05) 50%, transparent 75%)',
          pointerEvents: 'none',
          borderRadius: '50%',
          filter: 'blur(40px)',
        }}
      />

      {/* Top Header */}
      <header
        style={{
          height: '76px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0 48px',
          borderBottom: '1px solid rgba(255, 255, 255, 0.07)',
          position: 'relative',
          zIndex: 20,
        }}
      >
        <Link to="/" style={{ display: 'flex', alignItems: 'center', textDecoration: 'none' }}>
          <img src={garudLogo} alt="GARUD-AI" style={{ height: '38px', objectFit: 'contain' }} />
        </Link>

        <nav style={{ display: 'flex', gap: '32px' }}>
          <Link to="/" style={{ color: '#94a3b8', fontSize: '13.5px', textDecoration: 'none', fontWeight: 500 }}>
            Platform
          </Link>
          <Link to="/cases" style={{ color: '#94a3b8', fontSize: '13.5px', textDecoration: 'none', fontWeight: 500 }}>
            Investigations
          </Link>
          <Link to="/threat-intel" style={{ color: '#94a3b8', fontSize: '13.5px', textDecoration: 'none', fontWeight: 500 }}>
            Threat Intelligence
          </Link>
          <Link to="/evidence" style={{ color: '#94a3b8', fontSize: '13.5px', textDecoration: 'none', fontWeight: 500 }}>
            Resources
          </Link>
        </nav>

        <div className="cyber-secure-pill" style={{ padding: '8px 14px' }}>
          <ShieldCheckIcon size={18} color="#10b981" />
          <div className="cyber-secure-text">
            <span className="cyber-secure-title" style={{ fontSize: '11px' }}>
              Enterprise Secure <span className="dot" />
            </span>
            <span className="cyber-secure-sub" style={{ fontSize: '9px' }}>SOC 2 Ready</span>
          </div>
        </div>
      </header>

      {/* Main Split Section */}
      <div
        style={{
          flex: 1,
          display: 'grid',
          gridTemplateColumns: '1.2fr 0.9fr',
          padding: '40px 64px',
          gap: '50px',
          maxWidth: '1600px',
          width: '100%',
          margin: '0 auto',
          alignItems: 'center',
          position: 'relative',
          zIndex: 10,
        }}
      >
        {/* Left Side: Product Value Proposition */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '28px' }}>
          <div>
            <div
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                padding: '4px 14px',
                borderRadius: '9999px',
                background: 'rgba(0, 240, 255, 0.08)',
                border: '1px solid rgba(0, 240, 255, 0.25)',
                color: '#00f0ff',
                fontSize: '10.5px',
                fontWeight: 700,
                letterSpacing: '0.08em',
                marginBottom: '16px',
              }}
            >
              AI-POWERED CYBERSECURITY INVESTIGATION PLATFORM
            </div>

            <h1
              style={{
                fontSize: '48px',
                fontWeight: 800,
                lineHeight: 1.15,
                color: '#ffffff',
                letterSpacing: '-0.02em',
                margin: 0,
              }}
            >
              From APK to <br />
              <span style={{ color: '#00f0ff', textShadow: '0 0 25px rgba(0, 240, 255, 0.45)' }}>
                Actionable Intelligence
              </span>
            </h1>

            <p
              style={{
                fontSize: '15px',
                color: '#94a3b8',
                lineHeight: 1.6,
                maxWidth: '560px',
                marginTop: '14px',
              }}
            >
              Investigate Android malware, analyze behavioral patterns, trace threat campaigns, and turn complex data into clear, actionable intelligence with GARUD-AI.
            </p>
          </div>

          {/* 3 Feature Highlight Cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '14px' }}>
            <div
              style={{
                background: 'rgba(11, 20, 41, 0.6)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                borderRadius: '12px',
                padding: '18px 16px',
                backdropFilter: 'blur(8px)',
              }}
            >
              <div
                style={{
                  width: '36px',
                  height: '36px',
                  borderRadius: '8px',
                  background: 'rgba(0, 240, 255, 0.1)',
                  color: '#00f0ff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  marginBottom: '14px',
                  border: '1px solid rgba(0, 240, 255, 0.2)',
                }}
              >
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
                  <path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
                  <path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0" />
                  <path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5" />
                </svg>
              </div>
              <h3 style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc', margin: '0 0 6px 0' }}>
                Malware DNA Fingerprinting
              </h3>
              <p style={{ fontSize: '11px', color: '#64748b', lineHeight: 1.5, margin: 0 }}>
                Identify malware variants and behavioral patterns using intelligence reuse.
              </p>
            </div>

            <div
              style={{
                background: 'rgba(11, 20, 41, 0.6)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                borderRadius: '12px',
                padding: '18px 16px',
                backdropFilter: 'blur(8px)',
              }}
            >
              <div
                style={{
                  width: '36px',
                  height: '36px',
                  borderRadius: '8px',
                  background: 'rgba(0, 240, 255, 0.1)',
                  color: '#00f0ff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  marginBottom: '14px',
                  border: '1px solid rgba(0, 240, 255, 0.2)',
                }}
              >
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="m21 7.5-9-5.25L3 7.5m18 0-9 5.25m9-5.25v9l-9 5.25M3 7.5l9 5.25M3 7.5v9l9 5.25m0-5.25v9" />
                </svg>
              </div>
              <h3 style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc', margin: '0 0 6px 0' }}>
                APK Digital Twin Engine
              </h3>
              <p style={{ fontSize: '11px', color: '#64748b', lineHeight: 1.5, margin: 0 }}>
                Simulate and analyze APK behavior with virtual environments.
              </p>
            </div>

            <div
              style={{
                background: 'rgba(11, 20, 41, 0.6)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                borderRadius: '12px',
                padding: '18px 16px',
                backdropFilter: 'blur(8px)',
              }}
            >
              <div
                style={{
                  width: '36px',
                  height: '36px',
                  borderRadius: '8px',
                  background: 'rgba(0, 240, 255, 0.1)',
                  color: '#00f0ff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  marginBottom: '14px',
                  border: '1px solid rgba(0, 240, 255, 0.2)',
                }}
              >
                <ShieldCheckIcon size={20} />
              </div>
              <h3 style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc', margin: '0 0 6px 0' }}>
                Threat Intel & ATT&CK Mapping
              </h3>
              <p style={{ fontSize: '11px', color: '#64748b', lineHeight: 1.5, margin: 0 }}>
                Correlate malware reports, CVE data and MITRE ATT&CK for deeper investigation.
              </p>
            </div>
          </div>

          {/* Bottom Metric Badges */}
          <div style={{ display: 'flex', gap: '14px', flexWrap: 'wrap', marginTop: '10px' }}>
            <div
              style={{
                padding: '8px 16px',
                borderRadius: '9999px',
                background: 'rgba(16, 185, 129, 0.08)',
                border: '1px solid rgba(16, 185, 129, 0.25)',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                fontSize: '12px',
                color: '#cbd5e1',
              }}
            >
              <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#10b981' }} />
              <strong style={{ color: '#f8fafc' }}>1.2M+</strong> Threat indicators analyzed
            </div>

            <div
              style={{
                padding: '8px 16px',
                borderRadius: '9999px',
                background: 'rgba(0, 240, 255, 0.08)',
                border: '1px solid rgba(0, 240, 255, 0.25)',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                fontSize: '12px',
                color: '#cbd5e1',
              }}
            >
              <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#00f0ff' }} />
              <strong style={{ color: '#f8fafc' }}>200K+</strong> APK samples processed
            </div>

            <div
              style={{
                padding: '8px 16px',
                borderRadius: '9999px',
                background: 'rgba(168, 85, 247, 0.08)',
                border: '1px solid rgba(168, 85, 247, 0.25)',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                fontSize: '12px',
                color: '#cbd5e1',
              }}
            >
              <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#a855f7' }} />
              <strong style={{ color: '#f8fafc' }}>Global</strong> Threat campaigns monitored
            </div>
          </div>
        </div>

        {/* Right Side: Sign In Card */}
        <div
          style={{
            background: 'linear-gradient(135deg, rgba(12, 22, 44, 0.9) 0%, rgba(7, 13, 27, 0.96) 100%)',
            border: '1px solid rgba(0, 240, 255, 0.25)',
            borderRadius: '20px',
            padding: '40px',
            boxShadow: '0 20px 50px rgba(0, 0, 0, 0.6), 0 0 30px rgba(0, 240, 255, 0.1)',
            backdropFilter: 'blur(16px)',
          }}
        >
          <div style={{ marginBottom: '24px' }}>
            <span style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', letterSpacing: '0.1em' }}>
              WELCOME TO
            </span>
            <h2 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: '4px 0 0 0' }}>
              GARUD-<span style={{ color: '#00f0ff' }}>AI</span>
            </h2>
            <p style={{ fontSize: '13px', color: '#94a3b8', margin: '6px 0 0 0' }}>
              Sign in to your investigator workspace
            </p>
          </div>

          {loginError && (
            <div
              style={{
                background: 'rgba(239, 68, 68, 0.15)',
                border: '1px solid rgba(239, 68, 68, 0.3)',
                borderRadius: '8px',
                padding: '10px 14px',
                color: '#fca5a5',
                fontSize: '12px',
                marginBottom: '16px',
              }}
            >
              {loginError}
            </div>
          )}

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '6px' }}>
                Email address
              </label>
              <div style={{ position: 'relative' }}>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  placeholder="investigator@example.com"
                  style={{
                    width: '100%',
                    padding: '11px 14px 11px 38px',
                    borderRadius: '10px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '13px',
                    outline: 'none',
                    boxSizing: 'border-box',
                  }}
                  onFocus={(e) => (e.target.style.borderColor = '#00f0ff')}
                  onBlur={(e) => (e.target.style.borderColor = 'rgba(255, 255, 255, 0.12)')}
                />
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="#64748b"
                  strokeWidth="2"
                  style={{ position: 'absolute', left: '12px', top: '14px' }}
                >
                  <rect width="20" height="16" x="2" y="4" rx="2" />
                  <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
                </svg>
              </div>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '6px' }}>
                Password
              </label>
              <div style={{ position: 'relative' }}>
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  placeholder="••••••••••••"
                  style={{
                    width: '100%',
                    padding: '11px 40px 11px 38px',
                    borderRadius: '10px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '13px',
                    outline: 'none',
                    boxSizing: 'border-box',
                  }}
                  onFocus={(e) => (e.target.style.borderColor = '#00f0ff')}
                  onBlur={(e) => (e.target.style.borderColor = 'rgba(255, 255, 255, 0.12)')}
                />
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="#64748b"
                  strokeWidth="2"
                  style={{ position: 'absolute', left: '12px', top: '14px' }}
                >
                  <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                </svg>
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  style={{
                    position: 'absolute',
                    right: '12px',
                    top: '12px',
                    background: 'transparent',
                    border: 'none',
                    color: '#64748b',
                    cursor: 'pointer',
                    padding: 0,
                  }}
                >
                  {showPassword ? (
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  ) : (
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M9.88 9.88a3 3 0 1 0 4.24 4.24" />
                      <path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" />
                      <path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" />
                      <line x1="2" x2="22" y1="2" y2="22" />
                    </svg>
                  )}
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '12px' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#94a3b8', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  style={{ accentColor: '#00f0ff' }}
                />
                Remember me
              </label>
              <a href="#forgot" onClick={(e) => { e.preventDefault(); alert('Please contact the local platform operator to reset investigator credentials.'); }} style={{ color: '#38bdf8', textDecoration: 'none' }}>
                Forgot password?
              </a>
            </div>

            <button
              type="submit"
              disabled={isLoading}
              className="cyber-btn-primary"
              style={{
                width: '100%',
                justifyContent: 'center',
                padding: '12px',
                fontSize: '14px',
                marginTop: '6px',
              }}
            >
              {isLoading ? 'Authenticating…' : 'Sign in →'}
            </button>
          </form>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
              margin: '20px 0',
              color: '#475569',
              fontSize: '11px',
            }}
          >
            <div style={{ flex: 1, height: '1px', background: 'rgba(255, 255, 255, 0.08)' }} />
            <span>OR</span>
            <div style={{ flex: 1, height: '1px', background: 'rgba(255, 255, 255, 0.08)' }} />
          </div>

          <button
            type="button"
            onClick={handleQuickDemoAccess}
            className="cyber-btn-glass"
            style={{
              width: '100%',
              justifyContent: 'center',
              padding: '12px',
              fontSize: '13px',
            }}
          >
            <ShieldCheckIcon size={16} color="#00f0ff" />
            Continue with Secure Access →
          </button>

          <div
            style={{
              marginTop: '24px',
              textAlign: 'center',
              fontSize: '10.5px',
              color: '#64748b',
              lineHeight: 1.6,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '6px', marginBottom: '4px' }}>
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <rect width="18" height="11" x="3" y="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
              <span>Your data is encrypted and secure</span>
            </div>
            <div>SOC 2 Ready • Enterprise Grade • Privacy First</div>
          </div>
        </div>
      </div>
    </div>
  );
}

