import React, { useId } from 'react';

/**
 * ThreatFusion AI unified brand emblem — Hex-Prism Nexus.
 * Combines a protective hexagonal perimeter, converging network-fusion conduits
 * forming an architectural T-beam, and an emerald AI threat-detection core.
 */
export default function ThreatFusionLogo({ size = 30, className = '' }) {
  const uid = useId().replace(/:/g, '');
  const bgId = `tf-hex-bg-${uid}`;
  const rimId = `tf-hex-rim-${uid}`;
  const glowId = `tf-core-glow-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      role="img"
      aria-label="ThreatFusion AI"
    >
      <defs>
        <linearGradient id={bgId} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#131B22" />
          <stop offset="100%" stopColor="#070A0E" />
        </linearGradient>
        <linearGradient id={rimId} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22FF66" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
        <radialGradient id={glowId} cx="32" cy="32" r="24" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22FF66" stopOpacity="0.28" />
          <stop offset="100%" stopColor="#22FF66" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* Rounded hexagonal protection frame */}
      <path
        d="M29.60 4.59 Q32.00 3.20 34.40 4.59 L54.54 16.21 Q56.94 17.60 56.94 20.37 L56.94 43.63 Q56.94 46.40 54.54 47.79 L34.40 59.41 Q32.00 60.80 29.60 59.41 L9.46 47.79 Q7.06 46.40 7.06 43.63 L7.06 20.37 Q7.06 17.60 9.46 16.21 Z"
        fill={`url(#${bgId})`}
        stroke={`url(#${rimId})`}
        strokeWidth="2.5"
        strokeLinejoin="round"
      />
      <path
        d="M29.60 4.59 Q32.00 3.20 34.40 4.59 L54.54 16.21 Q56.94 17.60 56.94 20.37 L56.94 43.63 Q56.94 46.40 54.54 47.79 L34.40 59.41 Q32.00 60.80 29.60 59.41 L9.46 47.79 Q7.06 46.40 7.06 43.63 L7.06 20.37 Q7.06 17.60 9.46 16.21 Z"
        fill={`url(#${glowId})`}
      />

      {/* Faceted T-beam architecture */}
      <polygon points="16.5,18 47.5,18 44.2,23.6 19.8,23.6" fill="#F8FAFC" />

      {/* Converging network-security wings */}
      <polygon points="17.2,27.6 22.6,27.6 28.2,37.8 28.2,46.8 23.8,43.8 23.8,39.2" fill="#D1FAE5" />
      <polygon points="46.8,27.6 41.4,27.6 35.8,37.8 35.8,46.8 40.2,43.8 40.2,39.2" fill="#D1FAE5" />

      {/* AI threat-detection core prism */}
      <polygon points="32,26.4 37.2,31.6 32,36.8 26.8,31.6" fill="#22FF66" />
      <polygon points="32,29.7 33.9,31.6 32,33.5 30.1,31.6" fill="#080C10" />
    </svg>
  );
}
