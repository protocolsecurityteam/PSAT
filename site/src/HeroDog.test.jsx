import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";

import HeroDog from "./HeroDog.jsx";

function eyes(container) {
  return [...container.querySelectorAll(".ph-eye")].map((el) => el.textContent).join(" ");
}

function advance(ms) {
  act(() => {
    vi.advanceTimersByTime(ms);
  });
}

describe("HeroDog", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("starts with open eyes and holds them past load", () => {
    const { container } = render(<HeroDog src="dog.png" />);
    expect(eyes(container)).toBe("O O");
    advance(3900);
    expect(eyes(container)).toBe("O O");
  });

  it("blinks closed and back open while idle, switching instantly", () => {
    const { container } = render(<HeroDog src="dog.png" />);
    advance(4000);
    expect(eyes(container)).toBe("- -");
    advance(180);
    expect(eyes(container)).toBe("O O");
  });

  it("goes excited on a keyboard poke, sends up a heart above the head, then settles back to open", () => {
    const { container } = render(<HeroDog src="dog.png" />);
    // A click with no pointer behind it, as Enter or Space sends.
    fireEvent.click(screen.getByRole("button", { name: "Pet the dog" }));
    expect(eyes(container)).toBe("> <");

    const heart = container.querySelector(".ph-heart");
    expect(heart).not.toBeNull();
    expect(heart.style.getPropertyValue("--heart-x")).toBe("");
    expect(heart.textContent).toBe("♥︎");

    fireEvent.animationEnd(heart);
    expect(container.querySelector(".ph-heart")).toBeNull();

    advance(1200);
    expect(eyes(container)).toBe("O O");
  });

  it("gives every poke its own heart and stays excited while poked", () => {
    const { container } = render(<HeroDog src="dog.png" />);
    const dog = screen.getByRole("button", { name: "Pet the dog" });
    fireEvent.click(dog);
    advance(600);
    fireEvent.click(dog);
    advance(600);
    fireEvent.click(dog);
    advance(300);
    expect(container.querySelectorAll(".ph-heart")).toHaveLength(3);
    expect(eyes(container)).toBe("> <");
  });

  it("caps the hearts on screen and makes room again as they fade", () => {
    const { container } = render(<HeroDog src="dog.png" />);
    const dog = screen.getByRole("button", { name: "Pet the dog" });
    for (let i = 0; i < 40; i++) fireEvent.click(dog);
    const hearts = container.querySelectorAll(".ph-heart");
    expect(hearts).toHaveLength(25);

    fireEvent.animationEnd(hearts[0]);
    fireEvent.click(dog);
    expect(container.querySelectorAll(".ph-heart")).toHaveLength(25);
  });

  it("leaves no timers running once unmounted", () => {
    const { unmount } = render(<HeroDog src="dog.png" />);
    fireEvent.click(screen.getByRole("button", { name: "Pet the dog" }));
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
