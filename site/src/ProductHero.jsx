import React, { useEffect, useRef } from "react";

import HeroDog from "./HeroDog.jsx";

import tileA from "./assets/ball.png";
import tileB from "./assets/bone.png";
// Placeholder for the hero figure beside the title.
import heroFigure from "./assets/Rufus.png";

const CYCLE_WORDS = ["exploit", "backdoor", "privilege", "trap", "upgrade"];
const SCRAMBLE_CHARS = "abcdefghijklmnopqrstuvwxyz";
const HOLD_MS = 2400;
const SCRAMBLE_MS = 420;

function useCyclingWord(words) {
  const ref = useRef(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let wordIdx = 0;
    let raf = 0;
    let cycleStart = performance.now();
    let inScramble = false;
    let scrambleStart = 0;
    let nextIdx = 1;
    el.textContent = words[0];

    function tick(now) {
      const elapsed = now - cycleStart;
      if (!inScramble && elapsed > HOLD_MS) {
        inScramble = true;
        scrambleStart = now;
        nextIdx = (wordIdx + 1) % words.length;
      }
      if (inScramble) {
        const sElapsed = now - scrambleStart;
        if (sElapsed >= SCRAMBLE_MS) {
          inScramble = false;
          wordIdx = nextIdx;
          el.textContent = words[wordIdx];
          cycleStart = now;
        } else {
          const target = words[nextIdx];
          const len = Math.max(words[wordIdx].length, target.length);
          const progress = sElapsed / SCRAMBLE_MS;
          let out = "";
          for (let i = 0; i < len; i++) {
            if (i / len < progress) {
              out += target[i] || "";
            } else {
              out += SCRAMBLE_CHARS[Math.floor(Math.random() * SCRAMBLE_CHARS.length)];
            }
          }
          el.textContent = out;
        }
      }
      raf = requestAnimationFrame(tick);
    }
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [words]);
  return ref;
}

// Starts two cells past the top-left so the one-cell drift never exposes a
// gap; extra columns cover ultrawide screens, extra rows a hero taller than
// the viewport.
const TILE_ROWS = 12;
const TILE_COLS = 28;

function TileField() {
  const cells = [];
  for (let r = 0; r < TILE_ROWS; r++) {
    for (let c = 0; c < TILE_COLS; c++) {
      cells.push(
        <span key={`${r}-${c}`} className="ph-tile">
          <img src={(r + c) % 2 ? tileB : tileA} alt="" draggable="false" />
        </span>
      );
    }
  }
  return <div className="ph-tiles" aria-hidden="true">{cells}</div>;
}

export default function ProductHero() {
  const wordRef = useCyclingWord(CYCLE_WORDS);
  return (
    <section className="ph" aria-labelledby="ph-title">
      <TileField />
      <div className="ph-content">
        <header className="ph-meta">
          <span className="ph-meta-dot" />
          <span className="ph-meta-rule" />
          <span className="ph-meta-faint">v0.1</span>
        </header>

        <div className="ph-main">
          <div className="ph-text">
            <h1 id="ph-title" className="ph-title">
              Detect every<br />
              <span ref={wordRef} className="ph-title-em ph-title-em-dim">exploit</span><br />
              before they do.
            </h1>

            <p className="ph-sub">
              SNIF walks every contract a protocol touches —
              exposing owner traps, upgrade backdoors, privileged paths, and{' '}
              <em>the exploits a predator would hit first.</em>
            </p>
          </div>
          <HeroDog src={heroFigure} />
        </div>
      </div>
    </section>
  );
}
