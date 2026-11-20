import React, { useEffect, useRef, useState } from "react";

const EYES = { open: ["O", "O"], closed: ["-", "-"], excited: [">", "<"] };
const EYE_SCRAMBLE_CHARS = "O0o-~^><*x";
const FRAME_MS = 40;
// 0 switches the eyes instantly; above 0 they scramble like the title's word (try 80 for blinks, 240 for excitement;
// blinks need a short one or they read as a slow shuffle).
const BLINK_SCRAMBLE_MS = 0;
const EXCITE_SCRAMBLE_MS = 0;
const BLINK_HOLD_MS = 180;
// No blink this soon after load, so screenshots never catch one.
const FIRST_BLINK_MS = 4000;
const BLINK_GAP_MS = [3000, 6500];
const EXCITED_MS = 1200;

function randomChar() {
  return EYE_SCRAMBLE_CHARS[Math.floor(Math.random() * EYE_SCRAMBLE_CHARS.length)];
}

function blinkGap() {
  const [min, max] = BLINK_GAP_MS;
  return min + Math.random() * (max - min);
}

// Text eyes that blink at random while idle and go excited (> <) when poked. Like the title's cycling word, they write
// textContent directly; `excite` comes back through a ref so a click never re-renders mid-scramble.
function useDogEyes(onHeart) {
  const left = useRef(null);
  const right = useRef(null);
  const excite = useRef(() => {});

  useEffect(() => {
    const timers = new Set();
    const later = (fn, ms) => {
      const t = setTimeout(() => {
        timers.delete(t);
        fn();
      }, ms);
      timers.add(t);
      return t;
    };
    const cancel = (t) => {
      clearTimeout(t);
      timers.delete(t);
    };

    let token = 0;
    let blinkTimer = null;
    let excitedTimer = null;
    let excited = false;

    function write(l, r) {
      if (left.current) left.current.textContent = l;
      if (right.current) right.current.textContent = r;
    }

    // A newer `show` takes over from one still scrambling.
    function show(state, scrambleMs) {
      const mine = ++token;
      const [l, r] = EYES[state];
      if (scrambleMs <= 0) {
        write(l, r);
        return;
      }
      let frames = Math.max(1, Math.round(scrambleMs / FRAME_MS));
      const tick = () => {
        if (mine !== token) return;
        if (frames-- <= 0) {
          write(l, r);
          return;
        }
        write(randomChar(), randomChar());
        later(tick, FRAME_MS);
      };
      tick();
    }

    function scheduleBlink(ms) {
      cancel(blinkTimer);
      blinkTimer = later(() => {
        if (excited) return;
        show("closed", BLINK_SCRAMBLE_MS);
        blinkTimer = later(() => {
          if (excited) return;
          show("open", BLINK_SCRAMBLE_MS);
          scheduleBlink(blinkGap());
        }, BLINK_SCRAMBLE_MS + BLINK_HOLD_MS);
      }, ms);
    }

    excite.current = () => {
      cancel(blinkTimer);
      cancel(excitedTimer);
      if (!excited) show("excited", EXCITE_SCRAMBLE_MS);
      excited = true;
      // The heart follows once the excited eyes have settled.
      later(onHeart, EXCITE_SCRAMBLE_MS);
      excitedTimer = later(() => {
        excited = false;
        show("open", EXCITE_SCRAMBLE_MS);
        scheduleBlink(blinkGap());
      }, EXCITED_MS);
    };

    scheduleBlink(FIRST_BLINK_MS);
    return () => {
      token++;
      timers.forEach(clearTimeout);
      timers.clear();
      excite.current = () => {};
    };
  }, [onHeart]);

  return { left, right, excite };
}

let heartSeq = 0;

export default function HeroDog({ src }) {
  const [hearts, setHearts] = useState([]);
  // Stable, so the eyes' effect (and its blink schedule) isn't torn down by a heart re-render.
  const addHeart = useRef(() => {
    // Each heart drifts a little differently so a burst of clicks fans out.
    setHearts((current) => [...current, { id: ++heartSeq, drift: Math.round(Math.random() * 40 - 20) }]);
  }).current;
  const { left, right, excite } = useDogEyes(addHeart);

  const removeHeart = (id) => setHearts((current) => current.filter((h) => h.id !== id));

  return (
    <button type="button" className="ph-dog" aria-label="Pet the dog" onClick={() => excite.current()}>
      {/* Image and eyes sway together; hearts stay outside so they rise straight. */}
      <span className="ph-dog-head">
        <img className="ph-figure" src={src} alt="" draggable="false" />
        <span className="ph-eye ph-eye-l" ref={left} aria-hidden="true">O</span>
        <span className="ph-eye ph-eye-r" ref={right} aria-hidden="true">O</span>
      </span>
      {hearts.map((h) => (
        <span
          key={h.id}
          className="ph-heart"
          style={{ "--drift": `${h.drift}px` }}
          aria-hidden="true"
          onAnimationEnd={() => removeHeart(h.id)}
        >
          {/* U+FE0E keeps it a text heart instead of an emoji. */}
          {"♥︎"}
        </span>
      ))}
    </button>
  );
}
