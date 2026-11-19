// Original 24×24 pixel art for the plan cards. Each row is one line of pixels; "." is transparent and every other
// character is a palette key.

const PUG = {
  label: "Pixel art of a pug",
  palette: { f: "#c99a62", F: "#e3bb84", w: "#a87a48", k: "#3d3029", K: "#0f0b09", e: "#f4efe6", n: "#0f0b09", p: "#d9737a" },
  rows: [
    "........................",
    "........................",
    "...kkk............kkk...",
    "..kkkkkffffffffffkkkkk..",
    "..kkkkfFFFFFFFFFFfkkkk..",
    "..kkkfFFwwFFFFwwFFfkkk..",
    "..kk.fFFFwwwwwwFFFf.kk..",
    "....ffFwwFFFFFFwwFff....",
    "...fffFFFFwwwwFFFFfff...",
    "...ffkkkFFFFFFFFkkkff...",
    "..ffkKKKkFFFFFFkKKKkff..",
    "..fkKKeKKkFwwFkKKeKKkf..",
    "..fkKKKKKkwkkwkKKKKKkf..",
    "..fkkKKKkkkkkkkkKKKkkf..",
    "..ffkkkkkknnnnkkkkkkff..",
    "..fFwkkkkknnnnkkkkkwFf..",
    "..fFFwkkkkkkkkkkkkwFFf..",
    "...fFwwkkkkppkkkkwwFf...",
    "...ffFwkkkkppkkkkwFff...",
    "....ffwwkkkkkkkkwwff....",
    ".....fffwwwwwwwwfff.....",
    ".......ffffffffff.......",
    "........................",
    "........................",
  ],
};

const BLOODHOUND = {
  label: "Pixel art of a bloodhound",
  palette: {
    s: "#7e4222", r: "#a65a2c", R: "#cf8448", w: "#b56c38", E: "#b06a3c", D: "#8a4d2c", o: "#2b170f", K: "#140c08", e: "#f4efe6", h: "#8e3f28", n: "#1c1310", l: "#7a3f20", j: "#b8693a", M: "#e0a066",
  },
  rows: [
    "........................",
    "..........ssss..........",
    "........ssssssss........",
    ".......srrrRRrrrs.......",
    "......rRRRwwwwRRRr......",
    ".....rRRRRRRRRRRRRr.....",
    "....orRwwRRRRRRwwRro....",
    "...EDorRRRRRRRRRRroDE...",
    "..EDDDolllRRRRllloDDDE..",
    "..EDDDoleKRRRRKeloDDDE..",
    "..EDDDDrKKRRRRKKrDDDDE..",
    "..EDDDDohhRRRRhhoDDDDE..",
    "..EDDDDorRRMMRRroDDDDE..",
    "..EDDDDorRRMMRRroDDDDE..",
    "..EDDDDDorRMMRroDDDDDE..",
    "..EDDDDDorRMMRroDDDDDE..",
    "..EDDDDDorRnnRroDDDDDE..",
    "..EDDDDDornnnnroDDDDDE..",
    "..EDDDDDojrrrrjoDDDDDE..",
    "..EDDDDDljlrrljlDDDDDE..",
    "...EDDDDrjrllrjrDDDDE...",
    "...EDDDrrj....jrrDDDE...",
    "....EDDrr......rrDDE....",
    ".....EE..........EE.....",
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

function PixelArt({ art, size, className }) {
  const width = art.rows[0].length;
  const height = art.rows.length;
  return (
    <svg
      className={className}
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
export default function PlanArt({ planId, size = 72, className = "plan-art" }) {
  const art = ART[planId];
  return art ? <PixelArt art={art} size={size} className={className} /> : null;
}

export const PLAN_ART = ART;
