import React, { useState } from 'react';
import garudLogo from '../assets/logo.png';

interface LandingNavbarProps {
  onNavigateToApp: () => void;
  onReplayIntro: () => void;
}

export const LandingNavbar: React.FC<LandingNavbarProps> = ({
  onNavigateToApp,
  onReplayIntro,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const toggleMobileMenu = () => {
    setMobileMenuOpen((prev) => !prev);
  };

  const closeMobileMenu = () => {
    setMobileMenuOpen(false);
  };

  return (
    <header className="landing-navbar" role="banner">
      <div className="navbar-container">
        {/* Brand Logo Link */}
        <a href="/" className="navbar-brand" aria-label="GARUD-AI Homepage">
          <img src={garudLogo} alt="GARUD-AI" className="navbar-logo" />
        </a>

        {/* Desktop Navigation Links */}
        <nav className="navbar-links" aria-label="Main Navigation">
          <a href="#" className="navbar-link">Home</a>
          <a href="#features" className="navbar-link">Features</a>
          <a href="#innovations" className="navbar-link">Innovations</a>
          <a href="#how-it-works" className="navbar-link">How It Works</a>
          <a href="#about" className="navbar-link">About</a>
        </nav>

        {/* Action Buttons */}
        <div className="navbar-actions">
          <button
            type="button"
            className="navbar-btn-replay"
            onClick={onReplayIntro}
            title="Replay 3D cinematic intro"
            aria-label="Replay 3D cinematic introduction"
          >
            <span aria-hidden="true">↺</span> Replay 3D
          </button>

          <button
            type="button"
            className="navbar-btn-signin"
            onClick={onNavigateToApp}
            title="Sign in to investigator account"
            aria-label="Sign in to investigator account"
          >
            Sign In
          </button>

          <button
            type="button"
            className="navbar-btn-launch"
            onClick={onNavigateToApp}
            title="Launch investigator platform"
            aria-label="Launch investigator platform"
          >
            <span>Launch Platform</span>
            <span aria-hidden="true">→</span>
          </button>

          {/* Mobile Hamburger Toggle Button */}
          <button
            type="button"
            className="mobile-hamburger-btn"
            onClick={toggleMobileMenu}
            aria-expanded={mobileMenuOpen}
            aria-label="Toggle navigation menu"
          >
            <span className="hamburger-bar" />
            <span className="hamburger-bar" />
            <span className="hamburger-bar" />
          </button>
        </div>
      </div>

      {/* Mobile Drawer Navigation */}
      {mobileMenuOpen && (
        <div className="mobile-nav-drawer" role="dialog" aria-modal="true">
          <nav className="mobile-drawer-links">
            <a href="#" className="mobile-link" onClick={closeMobileMenu}>Home</a>
            <a href="#features" className="mobile-link" onClick={closeMobileMenu}>Features (PS1–PS6)</a>
            <a href="#innovations" className="mobile-link" onClick={closeMobileMenu}>Innovations (8 USPs)</a>
            <a href="#how-it-works" className="mobile-link" onClick={closeMobileMenu}>How It Works</a>
            <a href="#about" className="mobile-link" onClick={closeMobileMenu}>About & Specs</a>
          </nav>
          <div className="mobile-drawer-actions">
            <button
              type="button"
              className="navbar-btn-replay mobile-action-btn"
              onClick={() => { closeMobileMenu(); onReplayIntro(); }}
            >
              ↺ Replay 3D Intro
            </button>
            <button
              type="button"
              className="navbar-btn-launch mobile-action-btn"
              onClick={() => { closeMobileMenu(); onNavigateToApp(); }}
            >
              Launch Platform →
            </button>
          </div>
        </div>
      )}
    </header>
  );
};
