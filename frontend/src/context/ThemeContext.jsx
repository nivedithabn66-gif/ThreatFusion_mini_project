import React, { createContext, useContext, useEffect, useState } from 'react';

const THEME_STORAGE_KEY = 'threatfusion_theme_v1';

export const ACCENT_PRESETS = [
  { name: 'Enterprise Blue', primary: '#2563eb', secondary: '#7c3aed' },
  { name: 'Cyber Cyan', primary: '#0891b2', secondary: '#2563eb' },
  { name: 'Royal Indigo', primary: '#4f46e5', secondary: '#06b6d4' },
  { name: 'Electric Violet', primary: '#7c3aed', secondary: '#2563eb' },
  { name: 'Emerald Shield', primary: '#059669', secondary: '#0891b2' },
];

const DEFAULT_THEME = {
  mode: 'light',
  primaryAccent: '#2563eb',
  secondaryAccent: '#7c3aed',
  contrast: 'standard',
  cardStyle: 'glass',
  borderIntensity: 'subtle',
};

const ThemeContext = createContext(null);

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(THEME_STORAGE_KEY) || '{}');
      return { ...DEFAULT_THEME, ...saved, mode: saved.mode === 'dark' ? 'dark' : 'light' };
    } catch {
      return DEFAULT_THEME;
    }
  });

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', theme.mode);
    root.setAttribute('data-contrast', theme.contrast);
    root.setAttribute('data-card', theme.cardStyle);
    root.setAttribute('data-border', theme.borderIntensity);
    root.style.setProperty('--accent-primary', theme.primaryAccent);
    root.style.setProperty('--accent-secondary', theme.secondaryAccent);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify(theme));
    } catch {
      // Ignore storage quota errors
    }
  }, [theme]);

  const toggleMode = () =>
    setTheme((prev) => ({ ...prev, mode: prev.mode === 'light' ? 'dark' : 'light' }));

  const updateTheme = (patch) => setTheme((prev) => ({ ...prev, ...patch }));
  const resetTheme = () => setTheme(DEFAULT_THEME);

  return (
    <ThemeContext.Provider value={{ theme, toggleMode, updateTheme, resetTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
