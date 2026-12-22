import React, { useEffect, useState } from "react";

/**
 * WardenMascot — Reusable interactive AI Inspector mascot for WardenAI.
 *
 * Props:
 *   state: "idle" | "inspecting" | "thinking" | "success" | "warning" (default: "idle")
 *   size: number | string (default: 220)
 *   label: string | undefined (optional caption beneath mascot)
 *   showLabel: boolean (default: false)
 *   interactive: boolean (default: true — enables cursor gaze tracking)
 *   className: string
 */
const VALID_STATES = new Set(["idle", "inspecting", "thinking", "success", "warning"]);

const DEFAULT_LABELS = {
  idle: "Standing guard",
  inspecting: "Inspecting input…",
  thinking: "Analyzing context…",
  success: "Verified & safe",
  warning: "Threat detected!",
};

const MASCOT_CSS = `
.wm-root {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  background: transparent;
  user-select: none;
  position: relative;
}

.wm-stage {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  background: transparent;
}

.wm-svg {
  width: 100%;
  height: 100%;
  overflow: visible;
  background: transparent;
  filter: drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
  transition: filter 0.4s ease;
}

.wm-root[data-state="idle"] .wm-svg {
  filter: drop-shadow(0 0 22px rgba(255, 149, 0, 0.22)) drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
}
.wm-root[data-state="inspecting"] .wm-svg {
  filter: drop-shadow(0 0 32px rgba(255, 149, 0, 0.42)) drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
}
.wm-root[data-state="thinking"] .wm-svg {
  filter: drop-shadow(0 0 26px rgba(255, 179, 71, 0.34)) drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
}
.wm-root[data-state="success"] .wm-svg {
  filter: drop-shadow(0 0 30px rgba(34, 197, 94, 0.40)) drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
}
.wm-root[data-state="warning"] .wm-svg {
  filter: drop-shadow(0 0 34px rgba(255, 59, 48, 0.48)) drop-shadow(0 18px 28px rgba(0, 0, 0, 0.65));
}

/* Base groups */
.wm-body {
  transform-origin: 110px 145px;
  animation: wm-float 4.2s ease-in-out infinite;
}
.wm-head {
  transform-origin: 110px 84px;
  transition: transform 0.45s cubic-bezier(0.16, 1, 0.3, 1);
}
.wm-chest {
  transform-origin: 110px 148px;
  animation: wm-breathe 4.2s ease-in-out infinite;
}
.wm-mag-arm {
  transform-origin: 64px 136px;
  transition: transform 0.4s cubic-bezier(0.34, 1.56, 0.64, 1);
}
.wm-clip-arm {
  transform-origin: 156px 136px;
  transition: transform 0.4s cubic-bezier(0.34, 1.56, 0.64, 1);
}
.wm-eyes-group {
  transition: transform 0.16s ease-out;
}
.wm-shadow {
  transform-origin: 110px 212px;
  animation: wm-shadow-pulse 4.2s ease-in-out infinite;
}
.wm-shield-glow {
  transition: fill 0.4s ease, opacity 0.4s ease, filter 0.4s ease;
}

/* State: IDLE */
.wm-root[data-state="idle"] .wm-eyes-normal {
  animation: wm-eye-wander 7s ease-in-out infinite;
}

/* State: INSPECTING */
.wm-root[data-state="inspecting"] .wm-mag-arm {
  animation: wm-mag-scan 1.9s ease-in-out infinite;
}
.wm-root[data-state="inspecting"] .wm-scan-beam {
  opacity: 0.9;
  animation: wm-scan-pulse 1.1s ease-in-out infinite alternate;
}
.wm-root[data-state="inspecting"] .wm-particle {
  animation: wm-particle-float 1.6s ease-in-out infinite;
}
.wm-root[data-state="inspecting"] .wm-particle:nth-child(2) { animation-delay: 0.35s; }
.wm-root[data-state="inspecting"] .wm-particle:nth-child(3) { animation-delay: 0.7s; }
.wm-root[data-state="inspecting"] .wm-particle:nth-child(4) { animation-delay: 1.05s; }

/* State: THINKING */
.wm-root[data-state="thinking"] .wm-head {
  transform: rotate(-7deg) translateY(-1px);
}
.wm-root[data-state="thinking"] .wm-eyes-normal {
  animation: wm-eye-think 2.6s ease-in-out infinite;
}
.wm-root[data-state="thinking"] .wm-think-dot {
  animation: wm-dot-bounce 1.2s ease-in-out infinite;
}
.wm-root[data-state="thinking"] .wm-think-dot:nth-child(2) { animation-delay: 0.18s; }
.wm-root[data-state="thinking"] .wm-think-dot:nth-child(3) { animation-delay: 0.36s; }

/* State: SUCCESS */
.wm-root[data-state="success"] .wm-body {
  animation: wm-success-pop 0.7s cubic-bezier(0.34, 1.56, 0.64, 1) 1, wm-float 4.2s ease-in-out 0.7s infinite;
}
.wm-root[data-state="success"] .wm-success-ring {
  animation: wm-ring-expand 1.4s ease-out infinite;
}

/* State: WARNING */
.wm-root[data-state="warning"] .wm-body {
  animation: wm-warn-shake 0.48s ease-in-out 3, wm-float 3.2s ease-in-out 1.45s infinite;
}
.wm-root[data-state="warning"] .wm-warn-badge {
  animation: wm-warn-pulse 0.9s ease-in-out infinite alternate;
}
.wm-root[data-state="warning"] .wm-head {
  transform: rotate(3deg);
}

/* Keyframes */
@keyframes wm-float {
  0%, 100% { transform: translateY(0px); }
  50% { transform: translateY(-7px); }
}
@keyframes wm-breathe {
  0%, 100% { transform: scaleY(1); }
  50% { transform: scaleY(1.025); }
}
@keyframes wm-shadow-pulse {
  0%, 100% { transform: scaleX(1); opacity: 0.55; }
  50% { transform: scaleX(0.84); opacity: 0.34; }
}
@keyframes wm-mag-scan {
  0%, 100% { transform: translate(0px, 0px) rotate(-6deg); }
  35% { transform: translate(12px, -10px) rotate(12deg); }
  70% { transform: translate(-4px, -14px) rotate(-12deg); }
}
@keyframes wm-scan-pulse {
  from { opacity: 0.28; }
  to { opacity: 0.78; }
}
@keyframes wm-particle-float {
  0% { transform: translateY(0) scale(0.7); opacity: 0; }
  40% { opacity: 1; }
  100% { transform: translateY(-20px) scale(1.15); opacity: 0; }
}
@keyframes wm-eye-wander {
  0%, 100% { transform: translateX(0px); }
  30% { transform: translateX(2.2px); }
  65% { transform: translateX(-2px); }
}
@keyframes wm-eye-think {
  0%, 100% { transform: translate(2px, -1.5px); }
  50% { transform: translate(-2px, -2px); }
}
@keyframes wm-dot-bounce {
  0%, 80%, 100% { transform: translateY(0); opacity: 0.4; }
  40% { transform: translateY(-4px); opacity: 1; }
}
@keyframes wm-success-pop {
  0% { transform: scale(1) translateY(0); }
  38% { transform: scale(1.06) translateY(-14px); }
  72% { transform: scale(0.98) translateY(-2px); }
  100% { transform: scale(1) translateY(0); }
}
@keyframes wm-ring-expand {
  0% { transform: scale(0.85); opacity: 0.75; }
  100% { transform: scale(1.4); opacity: 0; }
}
@keyframes wm-warn-shake {
  0%, 100% { transform: translateX(0); }
  20% { transform: translateX(-5px) rotate(-2deg); }
  40% { transform: translateX(5px) rotate(2deg); }
  60% { transform: translateX(-4px) rotate(-1deg); }
  80% { transform: translateX(4px) rotate(1deg); }
}
@keyframes wm-warn-pulse {
  from { transform: scale(0.94); opacity: 0.85; }
  to { transform: scale(1.1); opacity: 1; }
}

.wm-label {
  margin-top: 8px;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  transition: color 0.35s ease;
}
.wm-root[data-state="idle"] .wm-label { color: #ff9500; }
.wm-root[data-state="inspecting"] .wm-label { color: #ffb347; }
.wm-root[data-state="thinking"] .wm-label { color: #ffd08a; }
.wm-root[data-state="success"] .wm-label { color: #34d399; }
.wm-root[data-state="warning"] .wm-label { color: #ff5b52; }
`;

export function WardenMascot({
  state = "idle",
  size = 220,
  label,
  showLabel = false,
  interactive = true,
  className = "",
}) {
  const activeState = VALID_STATES.has(state) ? state : "idle";
  const [blinking, setBlinking] = useState(false);
  const [gaze, setGaze] = useState({ x: 0, y: 0 });

  // Natural periodic blink
  useEffect(() => {
    let timer;
    const schedule = () => {
      timer = setTimeout(() => {
        if (activeState === "idle" || activeState === "thinking" || activeState === "inspecting") {
          setBlinking(true);
          setTimeout(() => setBlinking(false), 140);
        }
        schedule();
      }, 2800 + Math.random() * 4200);
    };
    schedule();
    return () => clearTimeout(timer);
  }, [activeState]);

  // Subtle cursor gaze tracking
  useEffect(() => {
    if (!interactive) return;
    const onMove = (e) => {
      const nx = (e.clientX / window.innerWidth - 0.5) * 6;
      const ny = (e.clientY / window.innerHeight - 0.5) * 4;
      setGaze({
        x: Math.max(-3.5, Math.min(3.5, nx)),
        y: Math.max(-2.5, Math.min(2.5, ny)),
      });
    };
    window.addEventListener("mousemove", onMove, { passive: true });
    return () => window.removeEventListener("mousemove", onMove);
  }, [interactive]);

  const accentHex =
    activeState === "success"
      ? "#22c55e"
      : activeState === "warning"
      ? "#ff453a"
      : "#ff9500";

  const pxSize = typeof size === "number" ? `${size}px` : size;

  return (
    <div className={`wm-root ${className}`} data-state={activeState}>
      <style>{MASCOT_CSS}</style>
      <div className="wm-stage" style={{ width: pxSize, height: pxSize }}>
        <svg className="wm-svg" viewBox="0 0 220 225" xmlns="http://www.w3.org/2000/svg" role="img" aria-label={`WardenAI mascot (${activeState})`}>
          <defs>
            <linearGradient id="wmHood" x1="20%" y1="5%" x2="85%" y2="95%">
              <stop offset="0%" stopColor="#2a2a30" />
              <stop offset="52%" stopColor="#141418" />
              <stop offset="100%" stopColor="#08080a" />
            </linearGradient>
            <linearGradient id="wmOrange" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#ffb347" />
              <stop offset="52%" stopColor="#ff9500" />
              <stop offset="100%" stopColor="#c45d00" />
            </linearGradient>
            <linearGradient id="wmVisor" x1="0%" y1="0%" x2="0%" y2="100%">
              <stop offset="0%" stopColor="#050507" />
              <stop offset="100%" stopColor="#15151c" />
            </linearGradient>
            <radialGradient id="wmLens" cx="35%" cy="30%" r="70%">
              <stop offset="0%" stopColor="#fff3d6" stopOpacity="0.65" />
              <stop offset="45%" stopColor="#ff9500" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#ff9500" stopOpacity="0.06" />
            </radialGradient>
            <linearGradient id="wmScreen" x1="0%" y1="0%" x2="0%" y2="100%">
              <stop offset="0%" stopColor="#1e1b18" />
              <stop offset="100%" stopColor="#0c0c10" />
            </linearGradient>
            <radialGradient id="wmAmbient" cx="50%" cy="48%" r="50%">
              <stop offset="0%" stopColor={accentHex} stopOpacity="0.28" />
              <stop offset="65%" stopColor={accentHex} stopOpacity="0.05" />
              <stop offset="100%" stopColor={accentHex} stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Subtle ambient neon aura */}
          <circle cx="110" cy="112" r="88" fill="url(#wmAmbient)" />

          {/* Success expanding shimmer ring */}
          {activeState === "success" && (
            <circle
              className="wm-success-ring"
              cx="110"
              cy="149"
              r="22"
              fill="none"
              stroke="#22c55e"
              strokeWidth="2.5"
              style={{ transformOrigin: "110px 149px" }}
            />
          )}

          {/* Ground shadow */}
          <ellipse className="wm-shadow" cx="110" cy="212" rx="46" ry="8" fill="#000" opacity="0.55" />

          <g className="wm-body">
            {/* Feet / boots */}
            <ellipse cx="90" cy="193" rx="15" ry="9" fill="#0f0f13" stroke={accentHex} strokeWidth="1.4" />
            <ellipse cx="130" cy="193" rx="15" ry="9" fill="#0f0f13" stroke={accentHex} strokeWidth="1.4" />

            {/* Hoodie torso */}
            <g className="wm-chest">
              <path
                d="M 67 132 C 67 116 84 110 110 110 C 136 110 153 116 153 132 L 157 177 C 157 187 148 193 138 193 L 82 193 C 72 193 63 187 63 177 Z"
                fill="url(#wmHood)"
                stroke={accentHex}
                strokeWidth="2.2"
              />
              {/* Orange chest shoulder stripes */}
              <path d="M 70 132 Q 86 124 110 124 Q 134 124 150 132" fill="none" stroke="url(#wmOrange)" strokeWidth="4.5" strokeLinecap="round" opacity="0.92" />
              {/* Hoodie drawstrings */}
              <path d="M 98 124 L 97 144" stroke="#ff9500" strokeWidth="2.4" strokeLinecap="round" />
              <path d="M 122 124 L 123 144" stroke="#ff9500" strokeWidth="2.4" strokeLinecap="round" />
              {/* Kangaroo pocket */}
              <path d="M 85 168 Q 110 174 135 168 L 139 185 Q 110 189 81 185 Z" fill="#0d0d11" stroke="rgba(255,149,0,0.4)" strokeWidth="1.4" />
              {/* Shield / Checkmark emblem on hoodie */}
              <path
                className="wm-shield-glow"
                d="M 110 134 L 123 139.5 L 121 153 C 120 159 115.5 163 110 165.5 C 104.5 163 100 159 99 153 L 97 139.5 Z"
                fill={activeState === "success" ? "#16a34a" : activeState === "warning" ? "#b91c1c" : "#15151b"}
                stroke={activeState === "success" ? "#4ade80" : activeState === "warning" ? "#ff5b52" : "#ff9500"}
                strokeWidth="2.2"
              />
              <path
                d="M 104.5 149.5 L 108.5 153.5 L 116 145"
                fill="none"
                stroke={activeState === "success" ? "#ecfdf5" : "#fff"}
                strokeWidth="2.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </g>

            {/* Right arm holding Digital Inspection Clipboard */}
            <g className="wm-clip-arm">
              <path d="M 149 130 C 166 135 174 148 168 160" fill="none" stroke="url(#wmHood)" strokeWidth="17" strokeLinecap="round" />
              <path d="M 149 130 C 166 135 174 148 168 160" fill="none" stroke={accentHex} strokeWidth="1.6" strokeLinecap="round" opacity="0.7" />
              {/* Clipboard */}
              <g transform="translate(152, 134) rotate(8)">
                <rect x="0" y="0" width="38" height="48" rx="6" fill="url(#wmScreen)" stroke={accentHex} strokeWidth="1.9" />
                <rect x="11" y="-4" width="16" height="8" rx="3" fill={accentHex} />
                {/* Digital checklist lines */}
                <line x1="8" y1="14" x2="29" y2="14" stroke="#ff9500" strokeWidth="2.2" strokeLinecap="round" opacity="0.95" />
                <line x1="8" y1="22" x2="24" y2="22" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" opacity="0.75" />
                <line x1="8" y1="30" x2="30" y2="30" stroke={activeState === "success" ? "#4ade80" : "#ff9500"} strokeWidth="2" strokeLinecap="round" opacity="0.85" />
                <line x1="8" y1="38" x2="20" y2="38" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" opacity="0.55" />
              </g>
              {/* Hand gripping clipboard */}
              <circle cx="155" cy="158" r="8" fill="#18181f" stroke={accentHex} strokeWidth="1.5" />
            </g>

            {/* Left arm holding Magnifying Glass */}
            <g className="wm-mag-arm">
              <path d="M 71 130 C 54 135 46 148 52 160" fill="none" stroke="url(#wmHood)" strokeWidth="17" strokeLinecap="round" />
              <path d="M 71 130 C 54 135 46 148 52 160" fill="none" stroke={accentHex} strokeWidth="1.6" strokeLinecap="round" opacity="0.7" />
              {/* Magnifying Glass */}
              <g transform="translate(20, 102)">
                {/* Scanning beam glow during inspecting */}
                <polygon
                  className="wm-scan-beam"
                  points="20,24 62,10 62,56"
                  fill="#ff9500"
                  opacity="0"
                />
                {/* Handle */}
                <line x1="30" y1="34" x2="45" y2="54" stroke="#ff9500" strokeWidth="6.5" strokeLinecap="round" />
                <line x1="30" y1="34" x2="45" y2="54" stroke="#1b1b22" strokeWidth="3.5" strokeLinecap="round" />
                {/* Rim & Lens */}
                <circle cx="20" cy="21" r="18" fill="url(#wmLens)" stroke="url(#wmOrange)" strokeWidth="4.5" />
                <path d="M 10 15 Q 15 9 23 9" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" opacity="0.7" />
              </g>
              {/* Hand */}
              <circle cx="62" cy="155" r="8" fill="#18181f" stroke={accentHex} strokeWidth="1.5" />
            </g>

            {/* Head + Hood */}
            <g className="wm-head">
              {/* Outer black hoodie shell with glowing orange rim */}
              <path
                d="M 110 24 C 146 24 166 49 166 84 C 166 108 152 123 134 126 C 126 128 118 128 110 128 C 102 128 94 128 86 126 C 68 123 54 108 54 84 C 54 49 74 24 110 24 Z"
                fill="url(#wmHood)"
                stroke={accentHex}
                strokeWidth="2.6"
              />
              {/* Orange inner hood trim */}
              <path
                d="M 110 35 C 138 35 153 54 153 81 C 153 102 141 114 110 116 C 79 114 67 102 67 81 C 67 54 82 35 110 35 Z"
                fill="none"
                stroke="url(#wmOrange)"
                strokeWidth="2.6"
                opacity="0.92"
              />
              {/* Specular highlight on top of hood */}
              <ellipse cx="92" cy="39" rx="22" ry="7" fill="#fff" opacity="0.1" transform="rotate(-14 92 39)" />

              {/* Dark glossy face visor */}
              <rect x="72" y="47" width="76" height="58" rx="24" fill="url(#wmVisor)" stroke="rgba(255,255,255,0.16)" strokeWidth="1.4" />
              <path d="M 86 55 Q 110 51 134 55" fill="none" stroke="rgba(255,255,255,0.22)" strokeWidth="1.8" strokeLinecap="round" />

              {/* Eyes + Expression */}
              <g
                className="wm-eyes-group"
                style={{
                  transform: `translate(${gaze.x}px, ${gaze.y}px)`,
                }}
              >
                {activeState === "success" ? (
                  <g>
                    <path d="M 87 77 Q 95 64 103 77" fill="none" stroke="#ffffff" strokeWidth="4.4" strokeLinecap="round" />
                    <path d="M 117 77 Q 125 64 133 77" fill="none" stroke="#ffffff" strokeWidth="4.4" strokeLinecap="round" />
                    <path d="M 101 89 Q 110 96 119 89" fill="none" stroke="#4ade80" strokeWidth="3" strokeLinecap="round" />
                  </g>
                ) : activeState === "warning" ? (
                  <g>
                    {/* Concerned angled brows */}
                    <path d="M 84 65 L 103 70" stroke="#ff6961" strokeWidth="3.4" strokeLinecap="round" />
                    <path d="M 117 70 L 136 65" stroke="#ff6961" strokeWidth="3.4" strokeLinecap="round" />
                    <ellipse cx="95" cy="79" rx="6.5" ry={blinking ? 1.2 : 8.5} fill="#ffffff" />
                    <ellipse cx="125" cy="79" rx="6.5" ry={blinking ? 1.2 : 8.5} fill="#ffffff" />
                    <path d="M 101 94 Q 110 87 119 94" fill="none" stroke="#ff9500" strokeWidth="2.8" strokeLinecap="round" />
                  </g>
                ) : (
                  <g className="wm-eyes-normal">
                    <ellipse cx="95" cy="75" rx={activeState === "inspecting" ? 6.8 : 7.4} ry={blinking ? 1.2 : activeState === "inspecting" ? 7.8 : 9.8} fill="#ffffff" />
                    <ellipse cx="125" cy="75" rx={activeState === "inspecting" ? 6.8 : 7.4} ry={blinking ? 1.2 : activeState === "thinking" ? 7.8 : activeState === "inspecting" ? 7.8 : 9.8} fill="#ffffff" />
                    {!blinking && (
                      <>
                        <circle cx="97.5" cy="71.5" r="2.1" fill="#0d0d12" opacity="0.22" />
                        <circle cx="127.5" cy="71.5" r="2.1" fill="#0d0d12" opacity="0.22" />
                      </>
                    )}
                    <path
                      d={
                        activeState === "thinking"
                          ? "M 104 90 Q 110 88 116 90"
                          : activeState === "inspecting"
                          ? "M 103 89 L 117 89"
                          : "M 103 88 Q 110 93 117 88"
                      }
                      fill="none"
                      stroke="#ff9500"
                      strokeWidth="2.6"
                      strokeLinecap="round"
                      opacity="0.9"
                    />
                  </g>
                )}
              </g>
            </g>

            {/* Inspecting floating orange particles */}
            {activeState === "inspecting" && (
              <g>
                <circle className="wm-particle" cx="28" cy="100" r="3" fill="#ff9500" />
                <circle className="wm-particle" cx="56" cy="92" r="2.4" fill="#ffb347" />
                <circle className="wm-particle" cx="42" cy="84" r="2.8" fill="#ffffff" opacity="0.85" />
                <circle className="wm-particle" cx="22" cy="122" r="2.2" fill="#ff9500" />
              </g>
            )}

            {/* Thinking 3-dot indicator */}
            {activeState === "thinking" && (
              <g transform="translate(152, 22)">
                <rect x="0" y="0" width="44" height="24" rx="12" fill="#18181f" stroke="#ff9500" strokeWidth="1.8" />
                <circle className="wm-think-dot" cx="12" cy="12" r="3" fill="#ff9500" />
                <circle className="wm-think-dot" cx="22" cy="12" r="3" fill="#ffb347" />
                <circle className="wm-think-dot" cx="32" cy="12" r="3" fill="#ff9500" />
              </g>
            )}

            {/* Warning animated triangle indicator */}
            {activeState === "warning" && (
              <g className="wm-warn-badge" transform="translate(156, 16)" style={{ transformOrigin: "174px 34px" }}>
                <polygon points="18,0 36,31 0,31" fill="#ff3b30" stroke="#ffb347" strokeWidth="2.2" strokeLinejoin="round" />
                <line x1="18" y1="10" x2="18" y2="20" stroke="#fff" strokeWidth="3.2" strokeLinecap="round" />
                <circle cx="18" cy="25.5" r="2" fill="#fff" />
              </g>
            )}
          </g>
        </svg>
      </div>
      {showLabel && <div className="wm-label">{label || DEFAULT_LABELS[activeState]}</div>}
    </div>
  );
}

export default WardenMascot;
