import { useCallback, useEffect, useRef, useState } from "react";

import { api } from "../api/client.js";
import ProtocolLogo from "../ProtocolLogo.jsx";
import { letterFor } from "../score/gradeBands.js";

function ScoreCard({ entry, onSelect }) {
  const { letter, tone, calibrated } = letterFor(entry.model_version, entry.grade_lambda);
  return (
    <li className="home-score-card-slot">
      <button type="button" className="home-score-card" onClick={() => onSelect(entry.company)}>
        <span className="home-score-card-head">
          <ProtocolLogo name={entry.company} />
          <span className="home-score-card-name">{entry.company}</span>
        </span>
        <span className={`home-score-card-letter ${tone ? `sc-tone-${tone}` : ""}`}>
          {letter || "—"}
        </span>
        <span className="home-score-card-figs">
          <span><span className="home-score-card-lambda">λ</span> <b>{entry.grade_lambda.toFixed(1)}</b></span>
          <span><span className="home-score-card-label">confidence</span> <b>{Math.round(entry.confidence_pct)}%</b></span>
        </span>
        {!calibrated && <span className="home-score-card-note">uncalibrated model {entry.model_version}</span>}
      </button>
    </li>
  );
}

// Below this a press is still a click, so a slightly shaky click opens its card.
const DRAG_THRESHOLD_PX = 5;
// Fallback for browsers without `scrollend`.
const SETTLE_FALLBACK_MS = 450;

// The scroll position, from 0, that puts each card at the track's start.
function snapPoints(track) {
  const origin = track.getBoundingClientRect().left - track.scrollLeft;
  const max = track.scrollWidth - track.clientWidth;
  return [...track.children].map((child) => Math.min(max, Math.max(0, child.getBoundingClientRect().left - origin)));
}

// Mouse click-and-drag on a scroll-snap track. Touch and trackpads already scroll it natively, so only a mouse is
// handled. Snapping is off while dragging (it would yank the track back to a card), and on release the track glides to
// the nearest card before snapping returns, so it never jumps.
function useDragScroll(trackRef) {
  const drag = useRef(null);
  const swallowClick = useRef(false);
  const settle = useRef(null);

  const endSettle = useCallback(() => {
    const el = trackRef.current;
    if (settle.current) {
      clearTimeout(settle.current.timer);
      el?.removeEventListener("scrollend", settle.current.done);
      settle.current = null;
    }
    el?.classList.remove("is-dragging");
  }, [trackRef]);

  useEffect(() => endSettle, [endSettle]);

  const onPointerDown = (e) => {
    if (e.pointerType !== "mouse" || e.button !== 0) return;
    endSettle();
    drag.current = { id: e.pointerId, startX: e.clientX, startScroll: e.currentTarget.scrollLeft, moved: false };
  };

  const onPointerMove = (e) => {
    const d = drag.current;
    if (!d || e.pointerId !== d.id) return;
    const el = e.currentTarget;
    const dx = e.clientX - d.startX;
    if (!d.moved) {
      if (Math.abs(dx) < DRAG_THRESHOLD_PX) return;
      d.moved = true;
      // Captured only once it's a drag, so a plain click still reaches its card.
      el.setPointerCapture?.(d.id);
      el.classList.add("is-dragging");
    }
    el.scrollLeft = d.startScroll - dx;
  };

  const onPointerUp = (e) => {
    const d = drag.current;
    if (!d || e.pointerId !== d.id) return;
    drag.current = null;
    if (!d.moved) return;
    const el = e.currentTarget;
    el.releasePointerCapture?.(d.id);
    // The release's click would open whichever card the drag ended on.
    swallowClick.current = true;
    setTimeout(() => { swallowClick.current = false; }, 0);

    const points = snapPoints(el);
    const target = points.reduce((best, p) => (Math.abs(p - el.scrollLeft) < Math.abs(best - el.scrollLeft) ? p : best), 0);
    if (Math.abs(target - el.scrollLeft) < 1) {
      endSettle();
      return;
    }
    const done = () => endSettle();
    settle.current = { done, timer: setTimeout(done, SETTLE_FALLBACK_MS) };
    el.addEventListener("scrollend", done, { once: true });
    el.scrollTo({ left: target, behavior: "smooth" });
  };

  const onClickCapture = (e) => {
    if (!swallowClick.current) return;
    swallowClick.current = false;
    e.preventDefault();
    e.stopPropagation();
  };

  return {
    onPointerDown,
    onPointerMove,
    onPointerUp,
    onPointerCancel: onPointerUp,
    onClickCapture,
    // Stops logo images being dragged out as files.
    onDragStart: (e) => e.preventDefault(),
  };
}

export default function ScoreCarousel({ onSelectCompany }) {
  const [scores, setScores] = useState([]);
  const [edges, setEdges] = useState({ start: true, end: true });
  const trackRef = useRef(null);
  const dragHandlers = useDragScroll(trackRef);

  useEffect(() => {
    const controller = new AbortController();
    api("/api/scores", { signal: controller.signal, silent: true })
      .then((rows) => {
        if (Array.isArray(rows)) setScores(rows.filter((r) => typeof r?.grade_lambda === "number"));
      })
      // Optional on the home page: without scores the section just doesn't render.
      .catch(() => {});
    return () => controller.abort();
  }, []);

  const measure = useCallback(() => {
    const el = trackRef.current;
    if (!el) return;
    setEdges({
      start: el.scrollLeft <= 1,
      end: el.scrollLeft + el.clientWidth >= el.scrollWidth - 1,
    });
  }, []);

  useEffect(() => {
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [measure, scores]);

  if (!scores.length) return null;

  function page(direction) {
    const el = trackRef.current;
    if (!el) return;
    el.scrollBy({ left: direction * el.clientWidth * 0.9, behavior: "smooth" });
  }

  return (
    <section className="home-scores" aria-labelledby="home-scores-title">
      <div className="home-scores-header">
        <div>
          <p className="home-eyebrow">Scored protocols</p>
          <h2 id="home-scores-title" className="home-section-title">Graded so far</h2>
        </div>
        <div className="home-scores-nav">
          <button type="button" aria-label="Previous protocols" disabled={edges.start} onClick={() => page(-1)}>←</button>
          <button type="button" aria-label="Next protocols" disabled={edges.end} onClick={() => page(1)}>→</button>
        </div>
      </div>
      <ul
        ref={trackRef}
        className="home-score-track"
        onScroll={measure}
        {...dragHandlers}
        tabIndex={0}
        aria-label="Protocol grades"
      >
        {scores.map((entry) => (
          <ScoreCard key={entry.company} entry={entry} onSelect={onSelectCompany} />
        ))}
      </ul>
    </section>
  );
}
