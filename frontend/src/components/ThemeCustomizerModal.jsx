import React from 'react';
import { AlertTriangle, CheckCircle2, Moon, RotateCcw, Sun, X } from 'lucide-react';
import {
  ACCENT_PRESETS,
  DARK_SURFACES,
  LIGHT_SURFACES,
  useTheme,
} from '../context/ThemeContext';

export default function ThemeCustomizerModal({ open, onClose }) {
  const { theme, contrastReport, updateTheme, resetTheme } = useTheme();
  if (!open) return null;

  const surfaceOptions = theme.mode === 'dark' ? DARK_SURFACES : LIGHT_SURFACES;
  const activeSurfaceKey = theme.mode === 'dark' ? 'darkSurface' : 'lightSurface';

  return (
    <div
      className="modal-backdrop"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Theme Customizer"
    >
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="card-title" style={{ marginBottom: 16 }}>
          <span>Appearance &amp; Theme System</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClose}
            aria-label="Close theme customizer"
          >
            <X size={15} />
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* Mode Selector */}
          <div>
            <div className="label">Color Mode</div>
            <div className="grid-2" style={{ gap: 10 }}>
              <button
                type="button"
                className={`btn btn-sm ${theme.mode === 'light' ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => updateTheme({ mode: 'light' })}
              >
                <Sun size={14} /> Light Ivory
              </button>
              <button
                type="button"
                className={`btn btn-sm ${theme.mode === 'dark' ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => updateTheme({ mode: 'dark' })}
              >
                <Moon size={14} /> Dark Matte
              </button>
            </div>
          </div>

          {/* Surface Background Preference */}
          <div>
            <div className="label">
              {theme.mode === 'dark' ? 'Dark Surface Palette' : 'Light Surface Palette'}
            </div>
            <div className="grid-3" style={{ gap: 8 }}>
              {surfaceOptions.map((surf) => {
                const selected = theme[activeSurfaceKey] === surf.id;
                return (
                  <button
                    key={surf.id}
                    type="button"
                    className="btn btn-ghost btn-sm"
                    style={{
                      justifyContent: 'flex-start',
                      borderColor: selected ? 'var(--accent-primary)' : undefined,
                      background: selected ? 'color-mix(in srgb, var(--accent-primary) 10%, transparent)' : undefined,
                      color: 'var(--text-primary)',
                    }}
                    onClick={() => updateTheme({ [activeSurfaceKey]: surf.id })}
                  >
                    <span
                      style={{
                        width: 13,
                        height: 13,
                        borderRadius: 4,
                        background: surf.canvas,
                        border: '1px solid var(--border-strong)',
                        flexShrink: 0,
                      }}
                    />
                    <span style={{ fontSize: 12 }}>{surf.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Accent Presets */}
          <div>
            <div className="label">Commercial Accent Palettes</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {ACCENT_PRESETS.map((preset) => {
                const targetPrimary = theme.mode === 'light' && preset.lightPrimary ? preset.lightPrimary : preset.primary;
                const targetSecondary = theme.mode === 'light' && preset.lightSecondary ? preset.lightSecondary : preset.secondary;
                const selected =
                  (theme.primaryAccent.toLowerCase() === targetPrimary.toLowerCase() ||
                    theme.primaryAccent.toLowerCase() === preset.primary.toLowerCase()) &&
                  (theme.secondaryAccent.toLowerCase() === targetSecondary.toLowerCase() ||
                    theme.secondaryAccent.toLowerCase() === preset.secondary.toLowerCase());
                return (
                  <button
                    key={preset.name}
                    type="button"
                    className="btn btn-ghost btn-sm"
                    style={{
                      borderColor: selected ? targetPrimary : undefined,
                      background: selected ? 'color-mix(in srgb, var(--accent-primary) 9%, transparent)' : undefined,
                      color: 'var(--text-primary)',
                    }}
                    onClick={() =>
                      updateTheme({
                        primaryAccent: targetPrimary,
                        secondaryAccent: targetSecondary,
                      })
                    }
                  >
                    <span
                      style={{
                        width: 11,
                        height: 11,
                        borderRadius: 2,
                        background: targetPrimary,
                        border: '1px solid var(--border-strong)',
                      }}
                    />
                    {preset.name}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Custom Accent Inputs */}
          <div className="grid-2" style={{ gap: 12 }}>
            <div>
              <label className="label" htmlFor="primary-color">
                Primary Accent
              </label>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <input
                  id="primary-color"
                  type="color"
                  value={theme.primaryAccent}
                  onChange={(e) => updateTheme({ primaryAccent: e.target.value })}
                  style={{
                    width: 42,
                    height: 36,
                    border: '1px solid var(--border-color)',
                    borderRadius: 8,
                    background: 'var(--bg-input)',
                    cursor: 'pointer',
                    padding: 2,
                  }}
                />
                <span className="mono-text" style={{ color: 'var(--text-secondary)' }}>
                  {theme.primaryAccent.toUpperCase()}
                </span>
              </div>
            </div>
            <div>
              <label className="label" htmlFor="secondary-color">
                Secondary Accent
              </label>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <input
                  id="secondary-color"
                  type="color"
                  value={theme.secondaryAccent}
                  onChange={(e) => updateTheme({ secondaryAccent: e.target.value })}
                  style={{
                    width: 42,
                    height: 36,
                    border: '1px solid var(--border-color)',
                    borderRadius: 8,
                    background: 'var(--bg-input)',
                    cursor: 'pointer',
                    padding: 2,
                  }}
                />
                <span className="mono-text" style={{ color: 'var(--text-secondary)' }}>
                  {theme.secondaryAccent.toUpperCase()}
                </span>
              </div>
            </div>
          </div>

          {/* Card / Border / Contrast Selectors */}
          <div className="grid-3" style={{ gap: 10 }}>
            <div>
              <label className="label" htmlFor="contrast-sel">Contrast</label>
              <select
                id="contrast-sel"
                className="select"
                value={theme.contrast}
                onChange={(e) => updateTheme({ contrast: e.target.value })}
              >
                <option value="standard">Standard</option>
                <option value="high">High</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="card-sel">Card Appearance</label>
              <select
                id="card-sel"
                className="select"
                value={theme.cardStyle}
                onChange={(e) => updateTheme({ cardStyle: e.target.value })}
              >
                <option value="elevated">Elevated</option>
                <option value="solid">Solid Flat</option>
                <option value="glass">Translucent</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="border-sel">Borders</label>
              <select
                id="border-sel"
                className="select"
                value={theme.borderIntensity}
                onChange={(e) => updateTheme({ borderIntensity: e.target.value })}
              >
                <option value="subtle">Subtle</option>
                <option value="medium">Medium</option>
                <option value="strong">Strong</option>
              </select>
            </div>
          </div>

          {/* Live Contrast Validation */}
          <div
            className="alert-info"
            style={{
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 8,
              background:
                contrastReport.buttonPass && contrastReport.surfacePass
                  ? 'color-mix(in srgb, var(--status-safe) 8%, transparent)'
                  : 'color-mix(in srgb, var(--status-warn) 10%, transparent)',
              borderColor:
                contrastReport.buttonPass && contrastReport.surfacePass
                  ? 'color-mix(in srgb, var(--status-safe) 28%, transparent)'
                  : 'color-mix(in srgb, var(--status-warn) 38%, transparent)',
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 12 }}>
              {contrastReport.buttonPass && contrastReport.surfacePass ? (
                <CheckCircle2 size={14} color="var(--status-safe)" />
              ) : (
                <AlertTriangle size={14} color="var(--status-warn)" />
              )}
              <span>
                Contrast Check: Button{' '}
                <strong className="mono-text">{contrastReport.buttonRatio}:1</strong> · Surface{' '}
                <strong className="mono-text">{contrastReport.surfaceRatio}:1</strong>
              </span>
            </span>
            <span className={`badge ${contrastReport.buttonPass && contrastReport.surfacePass ? 'badge-safe' : 'badge-warn'}`}>
              {contrastReport.buttonPass && contrastReport.surfacePass ? 'WCAG PASS' : 'LOW ACCENT CONTRAST'}
            </span>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4 }}>
            <button type="button" className="btn btn-ghost btn-sm" onClick={resetTheme}>
              <RotateCcw size={13} /> Reset Defaults
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={onClose}>
              Apply &amp; Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
