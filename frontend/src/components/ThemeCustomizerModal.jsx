import React from 'react';
import { RotateCcw, X } from 'lucide-react';
import { ACCENT_PRESETS, useTheme } from '../context/ThemeContext';

export default function ThemeCustomizerModal({ open, onClose }) {
  const { theme, updateTheme, resetTheme } = useTheme();
  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Theme Customizer">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="card-title" style={{ marginBottom: 18 }}>
          <span>Appearance &amp; Theme Customizer</span>
          <button className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Close theme customizer">
            <X size={15} />
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div>
            <div className="label">Accent Palettes</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {ACCENT_PRESETS.map((preset) => (
                <button
                  key={preset.name}
                  type="button"
                  className="btn btn-ghost btn-sm"
                  style={{
                    borderColor:
                      theme.primaryAccent === preset.primary ? preset.primary : undefined,
                  }}
                  onClick={() =>
                    updateTheme({
                      primaryAccent: preset.primary,
                      secondaryAccent: preset.secondary,
                    })
                  }
                >
                  <span
                    style={{
                      width: 12,
                      height: 12,
                      borderRadius: '50%',
                      background: `linear-gradient(135deg, ${preset.primary}, ${preset.secondary})`,
                    }}
                  />
                  {preset.name}
                </button>
              ))}
            </div>
          </div>

          <div className="grid-2">
            <div>
              <label className="label" htmlFor="primary-color">
                Primary Accent
              </label>
              <input
                id="primary-color"
                type="color"
                value={theme.primaryAccent}
                onChange={(e) => updateTheme({ primaryAccent: e.target.value })}
                style={{ width: '100%', height: 38, border: 'none', background: 'transparent', cursor: 'pointer' }}
              />
            </div>
            <div>
              <label className="label" htmlFor="secondary-color">
                Secondary Accent
              </label>
              <input
                id="secondary-color"
                type="color"
                value={theme.secondaryAccent}
                onChange={(e) => updateTheme({ secondaryAccent: e.target.value })}
                style={{ width: '100%', height: 38, border: 'none', background: 'transparent', cursor: 'pointer' }}
              />
            </div>
          </div>

          <div className="grid-3">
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
              <label className="label" htmlFor="card-sel">Card Style</label>
              <select
                id="card-sel"
                className="select"
                value={theme.cardStyle}
                onChange={(e) => updateTheme({ cardStyle: e.target.value })}
              >
                <option value="glass">Glass</option>
                <option value="solid">Solid</option>
                <option value="elevated">Elevated</option>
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

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 6 }}>
            <button type="button" className="btn btn-ghost btn-sm" onClick={resetTheme}>
              <RotateCcw size={13} /> Reset Defaults
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
