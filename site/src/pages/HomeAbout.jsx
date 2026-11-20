const PILLARS = [
  {
    n: "01",
    title: "Map",
    body: "Follow every proxy, owner, multisig and timelock from a protocol's contracts to the keys that actually control them.",
  },
  {
    n: "02",
    title: "Verify",
    body: "Match deployed bytecode against the audits that claim to cover it, and watch the chain for upgrades and role changes.",
  },
  {
    n: "03",
    title: "Grade",
    body: "Weigh each privileged path by the value it can reach and fold them into one score. Where the evidence is incomplete, the grade is withheld rather than guessed.",
  },
];

export default function HomeAbout() {
  return (
    <section id="about" className="home-about" aria-labelledby="home-about-title">
      <p className="home-eyebrow">About</p>
      <h2 id="home-about-title" className="home-section-title">Know who can move the money.</h2>
      <div className="home-about-lede">
        <p>
          SNIF maps the control surface of a DeFi protocol.
          Audits review code at one moment in time, but deployed contracts keep changing: implementations
          get upgraded, owners change hands, roles get granted. SNIF reads what is live on chain today.
        </p>
        <p>
          The goal is to make protocol risk legible to anyone deciding where to put their money,
          and to surface it before an attacker does.
        </p>
      </div>
      <ol className="home-about-pillars">
        {PILLARS.map((p) => (
          <li key={p.n} className="home-about-pillar">
            <span className="home-about-pillar-n">{p.n}</span>
            <h3>{p.title}</h3>
            <p>{p.body}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}
