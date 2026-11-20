// Original 24×24 pixel art for the plan cards, drawn in the site's own slate-and-teal palette (see .plan-art in
// plans.css). Each row is one line of pixels: "." is transparent, digits 0–4 are slate steps from darkest to lightest,
// and "a" is the teal accent.

const PALETTE = {
  0: "var(--art-0)",
  1: "var(--art-1)",
  2: "var(--art-2)",
  3: "var(--art-3)",
  4: "var(--art-4)",
  a: "var(--art-accent)",
};

const PUG = {
  label: "Pixel art of a pug",
  palette: PALETTE,
  rows: [
    "........................",
    "........................",
    "........................",
    "......333333333333......",
    "..11334444444444443311..",
    ".1113442224444222443111.",
    ".1113424442222444243111.",
    "..11344422444422444311..",
    "...334224444444422433...",
    "...311144222222441113...",
    "..33100014444441000133..",
    "..310a000142241000a013..",
    "..31000001211210000013..",
    "..31100011111111000113..",
    "..33111111000011111133..",
    "..34111111000011111143..",
    "..34211111111111111243..",
    "...341111111111111143...",
    "...3321111aaaa1111233...",
    "....332111aaaa111233....",
    ".....333211aa112333.....",
    ".......3333..3333.......",
    "........................",
    "........................",
  ],
};

// The paid tier's dog gets a teal rim light down its right-hand edge and a teal collar; the pug has neither.
const BLOODHOUND = {
  label: "Pixel art of a bloodhound",
  palette: PALETTE,
  rows: [
    "........................",
    "..........222a..........",
    "........2222222a........",
    ".......222233222a.......",
    "......23332222333a......",
    ".....2333333333333a.....",
    "....023223333332232a....",
    "...21023333333333201a...",
    "..2111011133331110111a..",
    "..211101a033330a10111a..",
    "..2111120033330021111a..",
    "..2111101133331101111a..",
    "..2111102334433201111a..",
    "..2111102334433201111a..",
    "..2111110234432011111a..",
    "..2111110234432011111a..",
    "..2111110230032011111a..",
    "..2111110200002011111a..",
    "..2111110422224011111a..",
    "..2111111412214111111a..",
    "...21111242112421111a...",
    "...2111aaaaaaaaaa111a...",
    "....211....aa....11a....",
    ".....22..........2a.....",
  ],
};

// One rect per horizontal run of a colour keeps the DOM small.
function runs(rows) {
  const out = [];
  rows.forEach((row, y) => {
    let x = 0;
    while (x < row.length) {
      const key = row[x];
      let end = x + 1;
      while (end < row.length && row[end] === key) end += 1;
      if (key !== ".") out.push({ key, x, y, width: end - x });
      x = end;
    }
  });
  return out;
}

function PixelArt({ art, size }) {
  const width = art.rows[0].length;
  const height = art.rows.length;
  return (
    <svg
      className="plan-art"
      role="img"
      aria-label={art.label}
      width={size}
      height={size}
      viewBox={`0 0 ${width} ${height}`}
      shapeRendering="crispEdges"
      xmlns="http://www.w3.org/2000/svg"
    >
      <title>{art.label}</title>
      {runs(art.rows).map(({ key, x, y, width: w }) => (
        <rect key={`${x}-${y}`} x={x} y={y} width={w} height={1} fill={art.palette[key]} />
      ))}
    </svg>
  );
}

const ART = { free: PUG, pro: BLOODHOUND };

// Keyed by plan id; the size is a multiple of 24 so every pixel lands on whole screen pixels.
export default function PlanArt({ planId, size = 72 }) {
  const art = ART[planId];
  if (!art) return null;
  return (
    <div className={`plan-art-tile plan-art-tile-${planId}`}>
      <PixelArt art={art} size={size} />
    </div>
  );
}

export const PLAN_ART = ART;
