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
// textContent directly; `excite` comes back through a ref so a click never re-renders mid-scramble. Each call keeps
// them excited for another EXCITED_MS, so stroking holds the look.
function useDogEyes() {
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
  }, []);

  return { left, right, excite };
}

// One heart per this much pointer travel while pressed: a slow stroke leaves a gentle trail, a scribble a burst.
const TRAIL_SPACING_PX = 50;
// Past this many on screen, new hearts are skipped until some fade.
const MAX_HEARTS = 25;

let heartSeq = 0;

function makeHeart(at) {
  return {
    id: ++heartSeq,
    // Percent of the dog's box; null puts it above the head (keyboard pokes have no pointer).
    x: at?.x ?? null,
    y: at?.y ?? null,
    // Slight variety so a trail looks organic, not stamped.
    drift: Math.round(Math.random() * 40 - 20),
    scale: at ? 0.65 + Math.random() * 0.35 : 1,
  };
}

function pointWithin(el, e) {
  const r = el.getBoundingClientRect();
  const x = e.clientX - r.left;
  const y = e.clientY - r.top;
  if (x < 0 || y < 0 || x > r.width || y > r.height) return null;
  return { px: e.clientX, py: e.clientY, x: (x / r.width) * 100, y: (y / r.height) * 100 };
}

export default function HeroDog({ src }) {
  const [hearts, setHearts] = useState([]);
  const { left, right, excite } = useDogEyes();
  // The active press: its pointer, last point inside the dog (null while outside), and travel since the last heart.
  const press = useRef(null);

  const spawn = (at) => {
    excite.current();
    setHearts((current) => (current.length >= MAX_HEARTS ? current : [...current, makeHeart(at)]));
  };
  const removeHeart = (id) => setHearts((current) => current.filter((h) => h.id !== id));

  const onPointerDown = (e) => {
    if (e.button !== 0) return;
    const at = pointWithin(e.currentTarget, e);
    if (!at) return;
    // Captured so moves keep arriving after the pointer leaves, which lets a stroke resume when it comes back.
    e.currentTarget.setPointerCapture?.(e.pointerId);
    press.current = { id: e.pointerId, last: at, travelled: 0 };
    spawn(at);
  };

  const onPointerMove = (e) => {
    const p = press.current;
    if (!p || e.pointerId !== p.id) return;
    const at = pointWithin(e.currentTarget, e);
    if (!at) {
      p.last = null;
      return;
    }
    if (!p.last) {
      p.last = at;
      p.travelled = 0;
      spawn(at);
      return;
    }
    p.travelled += Math.hypot(at.px - p.last.px, at.py - p.last.py);
    p.last = at;
    if (p.travelled >= TRAIL_SPACING_PX) {
      p.travelled = 0;
      spawn(at);
    }
  };

  const endPress = (e) => {
    if (press.current?.id !== e.pointerId) return;
    press.current = null;
    e.currentTarget.releasePointerCapture?.(e.pointerId);
  };

  // Pointer presses are handled on pointerdown; a click with no pointer behind it (detail 0) is Enter or Space.
  const onClick = (e) => {
    if (e.detail === 0) spawn(null);
  };

  return (
    <button
      type="button"
      className="ph-dog"
      aria-label="Pet the dog"
      onClick={onClick}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={endPress}
      onPointerCancel={endPress}
    >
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
          style={{
            "--drift": `${h.drift}px`,
            "--heart-scale": h.scale,
            ...(h.x !== null && { "--heart-x": `${h.x}%`, "--heart-y": `${h.y}%` }),
          }}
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
