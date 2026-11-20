import React from "react";
import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { setFetchHandler } from "../test/fetchMock.js";
import ScoreCarousel from "./ScoreCarousel.jsx";

const SCORES = [
  { company: "lido", model_version: "1.4.1-provisional", computed_at: null, grade_lambda: 91.2, confidence_pct: 82.4 },
  { company: "etherfi", model_version: "1.4.1-provisional", computed_at: null, grade_lambda: 58.0, confidence_pct: 60 },
  { company: "mystery", model_version: "9.9.9-unknown", computed_at: null, grade_lambda: 40.0, confidence_pct: 50 },
];

describe("ScoreCarousel", () => {
  it("renders a card per scored protocol with its letter and λ", async () => {
    setFetchHandler("/api/scores", () => SCORES);
    render(<ScoreCarousel onSelectCompany={() => {}} />);

    const lido = await screen.findByRole("button", { name: /lido/i });
    expect(lido).toHaveTextContent("A");
    expect(lido).toHaveTextContent("91.2");
    expect(lido).toHaveTextContent("82%");
    expect(screen.getByRole("button", { name: /etherfi/i })).toHaveTextContent("B−");
  });

  it("shows an uncalibrated model's λ without inventing a letter", async () => {
    setFetchHandler("/api/scores", () => SCORES);
    render(<ScoreCarousel onSelectCompany={() => {}} />);

    const card = await screen.findByRole("button", { name: /mystery/i });
    expect(card).toHaveTextContent("—");
    expect(card).toHaveTextContent(/uncalibrated model 9\.9\.9-unknown/);
  });

  it("opens the protocol when a card is clicked", async () => {
    setFetchHandler("/api/scores", () => SCORES);
    const onSelect = vi.fn();
    render(<ScoreCarousel onSelectCompany={onSelect} />);

    fireEvent.click(await screen.findByRole("button", { name: /etherfi/i }));
    expect(onSelect).toHaveBeenCalledWith("etherfi");
  });

  it.each([
    ["an empty list", () => []],
    ["a non-list payload", () => ({})],
    ["a server error", () => new Response("{}", { status: 500 })],
  ])("renders nothing for %s", async (_label, respond) => {
    let hit = false;
    setFetchHandler("/api/scores", (...args) => { hit = true; return respond(...args); });
    const { container } = render(<ScoreCarousel onSelectCompany={() => {}} />);
    await waitFor(() => expect(hit).toBe(true));
    expect(container).toBeEmptyDOMElement();
  });
});
