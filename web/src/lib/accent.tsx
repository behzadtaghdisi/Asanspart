import { createContext, useContext, useState, type ReactNode } from "react";
import type { Accent } from "../theme";

const KEY = "asp-accent";
const Ctx = createContext<{ accent: Accent; setAccent: (a: Accent) => void }>({
  accent: "lime",
  setAccent: () => {},
});

function initial(): Accent {
  try {
    const v = localStorage.getItem(KEY);
    if (v === "lime" || v === "sand" || v === "ocean" || v === "violet")
      return v;
  } catch {
    /* storage unavailable */
  }
  return "lime";
}

export function AccentProvider({ children }: { children: ReactNode }) {
  const [accent, set] = useState<Accent>(initial);
  const setAccent = (a: Accent) => {
    set(a);
    try {
      localStorage.setItem(KEY, a);
    } catch {
      /* storage unavailable */
    }
  };
  return <Ctx.Provider value={{ accent, setAccent }}>{children}</Ctx.Provider>;
}

export const useAccent = () => useContext(Ctx);
