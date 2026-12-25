import type { Assessment } from "./types";

const KEY = "hndl.briefings.v1";
const PREVIOUS_KEY = "quorum.briefings.v1";

export function loadBriefings(): Assessment[] {
  if (typeof localStorage === "undefined") return [];
  try {
    const raw = localStorage.getItem(KEY) ?? localStorage.getItem(PREVIOUS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Assessment[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveBriefing(assessment: Assessment): void {
  const next = [assessment, ...loadBriefings().filter((item) => item.id !== assessment.id)].slice(0, 40);
  localStorage.setItem(KEY, JSON.stringify(next));
}

export function getBriefing(id: string): Assessment | null {
  return loadBriefings().find((item) => item.id === id) ?? null;
}

export function deleteBriefing(id: string): void {
  localStorage.setItem(KEY, JSON.stringify(loadBriefings().filter((item) => item.id !== id)));
}
