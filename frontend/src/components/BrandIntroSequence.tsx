import { useEffect, useRef, useState } from 'react';

type GlyphDef = {
  w: number;
  outer: [number, number][];
  holes?: [number, number][][];
};

const GLYPHS: Record<string, GlyphDef> = {
  D: {
    w: 96,
    outer: [[0, 0], [64, 0], [96, 32], [96, 128], [64, 160], [0, 160]],
    holes: [[[26, 26], [54, 26], [70, 42], [70, 118], [54, 134], [26, 134]]],
  },
  E: {
    w: 86,
    outer: [[0, 0], [86, 0], [86, 26], [26, 26], [26, 66], [74, 66], [74, 92], [26, 92], [26, 134], [86, 134], [86, 160], [0, 160]],
  },
  L: {
    w: 82,
    outer: [[0, 0], [26, 0], [26, 134], [82, 134], [82, 160], [0, 160]],
  },
  G: {
    w: 98,
    outer: [[26, 0], [98, 0], [98, 26], [32, 26], [26, 34], [26, 126], [32, 134], [72, 134], [72, 96], [48, 96], [48, 72], [98, 72], [98, 160], [26, 160], [0, 134], [0, 26]],
  },
  A: {
    w: 98,
    outer: [[32, 0], [66, 0], [98, 160], [70, 160], [62, 120], [36, 120], [28, 160], [0, 160]],
    holes: [[[49, 30], [40, 94], [58, 94]]],
  },
  T: {
    w: 90,
    outer: [[0, 0], [90, 0], [90, 26], [58, 26], [58, 160], [32, 160], [32, 26], [0, 26]],
  },
  '-': {
    w: 44,
    outer: [[6, 68], [38, 68], [38, 94], [6, 94]],
  },
  X: {
    w: 98,
    outer: [[0, 0], [30, 0], [49, 54], [68, 0], [98, 0], [64, 80], [98, 160], [68, 160], [49, 106], [30, 160], [0, 160], [34, 80]],
  },
};

const WORD = ['D', 'E', 'L', 'E', 'G', 'A', 'T', 'E', '-', 'X'];
const GAP = 16;
const TOTAL_W = WORD.reduce((acc, ch) => acc + GLYPHS[ch].w, 0) + GAP * (WORD.length - 1);
const GLYPH_H = 160;
const DURATION_MS = 6400;
const HOLD_MS = 850;

function toSvgPath(pts: [number, number][], ox: number): string {
  return pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${ox + x} ${y}`).join(' ') + ' Z';
}

const clamp01 = (v: number) => Math.max(0, Math.min(1, v));
const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const seg = (t: number, a: number, b: number) => clamp01((t - a) / (b - a));

export function BrandIntroSequence({
  onComplete,
  onSkip,
  isExiting = false,
}: {
  onComplete?: () => void;
  onSkip?: () => void;
  isExiting?: boolean;
}) {
  const [elapsedMs, setElapsedMs] = useState<number>(() => {
    if (typeof window === 'undefined') return DURATION_MS;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return DURATION_MS;
    return 0;
  });
  const completedRef = useRef(false);

  const isRevealComplete = elapsedMs >= DURATION_MS;

  useEffect(() => {
    if (elapsedMs >= DURATION_MS) return undefined;
    let raf = 0;
    const start = performance.now() - elapsedMs;
    const tick = (now: number) => {
      const next = Math.min(DURATION_MS, now - start);
      setElapsedMs(next);
      if (next < DURATION_MS) {
        raf = requestAnimationFrame(tick);
      }
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!isRevealComplete || completedRef.current) return undefined;
    const timer = window.setTimeout(() => {
      if (!completedRef.current) {
        completedRef.current = true;
        onComplete?.();
      }
    }, HOLD_MS);
    return () => window.clearTimeout(timer);
  }, [isRevealComplete, onComplete]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !completedRef.current) {
        completedRef.current = true;
        onSkip?.();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onSkip]);

  const handleSkip = () => {
    if (completedRef.current) return;
    completedRef.current = true;
    onSkip?.();
  };

  const t = elapsedMs / 1000; // 0..6.4
  // Scene 1-2: Extreme single-letter D zoom (scale 6.8 -> 1.0)
  const zoomT = ease(seg(t, 0.55, 3.35));
  const scale = 6.8 * (1 - zoomT) + 1.0 * zoomT;
  const shiftX = (1 - zoomT) * 380; // centers on 'D' during extreme zoom
  const shiftY = (1 - zoomT) * 18;

  const guideAlpha = ease(seg(t, 0.15, 0.9)) * (1 - ease(seg(t, 4.7, 5.5)));
  const statementAlpha = ease(seg(t, 5.1, 5.9));

  let cursor = 0;
  const letterNodes = WORD.map((ch, idx) => {
    const g = GLYPHS[ch];
    const ox = cursor;
    cursor += g.w + GAP;

    const dOuter = toSvgPath(g.outer, ox);
    const dAll = g.holes ? `${dOuter} ${g.holes.map((h) => toSvgPath(h, ox)).join(' ')}` : dOuter;
    const outlineProg = idx === 0 ? ease(seg(t, 0.1, 0.85)) : ease(seg(t, 1.45 + idx * 0.12, 2.55 + idx * 0.12));
    const fillProg = ease(seg(t, 3.6 + idx * 0.11, 4.45 + idx * 0.11));

    return { ch, idx, ox, g, dAll, outlineProg, fillProg };
  });

  return (
    <section
      className={`dx-kinetic-stage ${isExiting ? 'is-exiting' : ''}`}
      aria-label="DELEGATE-X typographic brand introduction"
    >
      <div className="dx-kinetic-canvas">
        <svg
          className="dx-kinetic-svg"
          viewBox={`-60 -90 ${TOTAL_W + 120} ${GLYPH_H + 190}`}
          preserveAspectRatio="xMidYMid meet"
          role="img"
          aria-label="DELEGATE-X animated geometric wordmark"
        >
          <g
            transform={`translate(${TOTAL_W / 2 + shiftX}, ${GLYPH_H / 2 + shiftY}) scale(${scale}) translate(${-TOTAL_W / 2}, ${-GLYPH_H / 2})`}
          >
            {/* Geometric construction lines & identity/delegation guides */}
            {guideAlpha > 0.01 ? (
              <g opacity={guideAlpha}>
                <line x1={-40} y1={0} x2={TOTAL_W + 40} y2={0} stroke="#3d5a3e" strokeWidth={1.1} opacity={0.55} />
                <line x1={-40} y1={GLYPH_H} x2={TOTAL_W + 40} y2={GLYPH_H} stroke="#3d5a3e" strokeWidth={1.1} opacity={0.55} />
                <line x1={120} y1={-42} x2={TOTAL_W - 120} y2={-42} stroke="#3d5a3e" strokeWidth={1} strokeDasharray="5 5" opacity={0.65} />
                {[120, TOTAL_W / 2, TOTAL_W - 120].map((cx, i) => (
                  <g key={cx}>
                    <circle cx={cx} cy={-42} r={5} fill="#f3f2ee" stroke="#3d5a3e" strokeWidth={1.4} />
                    <text
                      x={cx}
                      y={-56}
                      textAnchor="middle"
                      fill="#3d5a3e"
                      fontSize="10"
                      fontFamily="DM Mono, monospace"
                      letterSpacing="1.2"
                    >
                      {i === 0 ? 'CONTROLLER' : i === 1 ? 'DELEGATION' : 'EXECUTION'}
                    </text>
                  </g>
                ))}
              </g>
            ) : null}

            {/* Individual letterform transformations */}
            {letterNodes.map(({ idx, ox, dAll, g, outlineProg, fillProg }) => (
              <g key={idx}>
                {guideAlpha > 0.01 ? (
                  <line
                    x1={ox}
                    y1={-24}
                    x2={ox}
                    y2={GLYPH_H + 24}
                    stroke="#3d5a3e"
                    strokeWidth={0.9}
                    opacity={guideAlpha * 0.28}
                  />
                ) : null}

                {fillProg > 0.01 ? (
                  <path
                    d={dAll}
                    fill="#141815"
                    fillRule="evenodd"
                    opacity={fillProg}
                  />
                ) : null}

                {outlineProg > 0.01 && fillProg < 0.99 ? (
                  <g opacity={1 - fillProg * 0.85}>
                    <path
                      d={dAll}
                      fill="none"
                      stroke="#141815"
                      strokeWidth={Math.max(0.45, 2.2 / Math.sqrt(scale))}
                      strokeDasharray={900}
                      strokeDashoffset={900 * (1 - outlineProg)}
                    />
                    {guideAlpha > 0.05
                      ? g.outer.map(([px, py], vi) => {
                          const sq = Math.max(1.2, 5 / Math.sqrt(scale));
                          return (
                            <rect
                              key={vi}
                              x={ox + px - sq / 2}
                              y={py - sq / 2}
                              width={sq}
                              height={sq}
                              fill="#3d5a3e"
                              opacity={guideAlpha}
                            />
                          );
                        })
                      : null}
                  </g>
                ) : null}
              </g>
            ))}
          </g>
        </svg>

        <p className="dx-kinetic-tagline" style={{ opacity: statementAlpha }}>
          Delegation without <em>blind trust.</em>
        </p>
      </div>

      <div className="dx-kinetic-controls">
        <button
          type="button"
          className="dx-kinetic-skip"
          onClick={handleSkip}
          aria-label="Skip brand introduction"
        >
          Skip Intro
        </button>
      </div>
    </section>
  );
}
