import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';

const THEME_STORAGE_KEY = 'threatfusion_theme_v3';

export const ACCENT_PRESETS = [
  { name: 'DFX Electric Green', primary: '#22ff66', secondary: '#10b981', lightPrimary: '#0d7a3e', lightSecondary: '#047857' },
  { name: 'Signal Emerald', primary: '#10b981', secondary: '#059669', lightPrimary: '#047857', lightSecondary: '#0f766e' },
  { name: 'Terminal Lime', primary: '#4ade80', secondary: '#22c55e', lightPrimary: '#15803d', lightSecondary: '#0d7a3e' },
  { name: 'Amber Telemetry', primary: '#f59e0b', secondary: '#d97706', lightPrimary: '#b45309', lightSecondary: '#92400e' },
  { name: 'Monochrome Steel', primary: '#e5e7eb', secondary: '#9ca3af', lightPrimary: '#18181b', lightSecondary: '#3f3f46' },
];

export const LIGHT_SURFACES = [
  { id: 'ivory-paper', label: 'Warm Ivory', canvas: '#f5f4f0', card: '#ffffff' },
  { id: 'studio-white', label: 'Editorial White', canvas: '#f8f9fa', card: '#ffffff' },
  { id: 'stone-slate', label: 'Architectural Stone', canvas: '#eceae4', card: '#faf9f6' },
];

export const DARK_SURFACES = [
  { id: 'dfx-black', label: 'DFX Matte Black', canvas: '#050608', card: '#0b0d11' },
  { id: 'charcoal', label: 'Deep Charcoal', canvas: '#0a0c10', card: '#11141a' },
  { id: 'graphite', label: 'Obsidian Graphite', canvas: '#0c0e12', card: '#14171f' },
];

const DEFAULT_THEME = {
  mode: 'dark',
  primaryAccent: '#22ff66',
  secondaryAccent: '#10b981',
  lightSurface: 'ivory-paper',
  darkSurface: 'dfx-black',
  contrast: 'standard',
  cardStyle: 'solid',
  borderIntensity: 'subtle',
};

function parseHex(hex) {
  if (typeof hex !== 'string') return null;
  const clean = hex.trim().replace(/^#/, '');
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }
  return null;
}

function channelLuminance(v) {
  const s = v / 255;
  return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
}

export function getRelativeLuminance(hex) {
  const rgb = parseHex(hex);
  if (!rgb) return 0.5;
  const [r, g, b] = rgb.map(channelLuminance);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function getContrastRatio(hexA, hexB) {
  const lumA = getRelativeLuminance(hexA);
  const lumB = getRelativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

export function getReadableOnColor(bgHex) {
  const whiteRatio = getContrastRatio(bgHex, '#ffffff');
  const darkRatio = getContrastRatio(bgHex, '#050608');
  return whiteRatio >= darkRatio ? '#ffffff' : '#050608';
}

const ThemeContext = createContext(null);

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(THEME_STORAGE_KEY) || '{}');
      return {
        ...DEFAULT_THEME,
        ...saved,
        mode: saved.mode === 'light' ? 'light' : 'dark',
      };
    } catch {
      return DEFAULT_THEME;
    }
  });

  const activeSurface = theme.mode === 'dark' ? theme.darkSurface : theme.lightSurface;

  // Automatically pick crisp high-contrast forest green in Light mode if user is using default DFX electric green
  const resolvedPrimary = useMemo(() => {
    if (theme.mode === 'light' && theme.primaryAccent.toLowerCase() === '#22ff66') {
      return '#0d7a3e';
    }
    return theme.primaryAccent;
  }, [theme.mode, theme.primaryAccent]);

  const resolvedSecondary = useMemo(() => {
    if (theme.mode === 'light' && theme.secondaryAccent.toLowerCase() === '#10b981') {
      return '#047857';
    }
    return theme.secondaryAccent;
  }, [theme.mode, theme.secondaryAccent]);

  const contrastReport = useMemo(() => {
    const surfaceList = theme.mode === 'dark' ? DARK_SURFACES : LIGHT_SURFACES;
    const activeSurfaceObj = surfaceList.find((s) => s.id === activeSurface) || surfaceList[0];
    const buttonInk = getReadableOnColor(resolvedPrimary);
    const buttonRatio = getContrastRatio(resolvedPrimary, buttonInk);
    const surfaceRatio = getContrastRatio(resolvedPrimary, activeSurfaceObj.card);

    return {
      buttonInk,
      buttonRatio: Number(buttonRatio.toFixed(2)),
      surfaceRatio: Number(surfaceRatio.toFixed(2)),
      surfaceCardHex: activeSurfaceObj.card,
      buttonPass: buttonRatio >= 4.5,
      surfacePass: surfaceRatio >= 3.0,
    };
  }, [theme.mode, resolvedPrimary, activeSurface]);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', theme.mode);
    root.setAttribute('data-surface', activeSurface);
    root.setAttribute('data-contrast', theme.contrast);
    root.setAttribute('data-card', theme.cardStyle);
    root.setAttribute('data-border', theme.borderIntensity);
    root.style.setProperty('--accent-primary', resolvedPrimary);
    root.style.setProperty('--accent-secondary', resolvedSecondary);
    root.style.setProperty('--accent-contrast', contrastReport.buttonInk);
    try {
      localStorage.setItem(
        THEME_STORAGE_KEY,
        JSON.stringify({ ...theme, surfacePreset: activeSurface })
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [theme, activeSurface, resolvedPrimary, resolvedSecondary, contrastReport.buttonInk]);

  const toggleMode = () =>
    setTheme((prev) => ({ ...prev, mode: prev.mode === 'light' ? 'dark' : 'light' }));

  const updateTheme = (patch) => setTheme((prev) => ({ ...prev, ...patch }));
  const resetTheme = () => setTheme(DEFAULT_THEME);

  return (
    <ThemeContext.Provider
      value={{
        theme: { ...theme, primaryAccent: resolvedPrimary, secondaryAccent: resolvedSecondary, surfacePreset: activeSurface },
        contrastReport,
        toggleMode,
        updateTheme,
        resetTheme,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
