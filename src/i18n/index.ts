import { en, type Dict, type Key } from "./en";
import { de } from "./de";
import { fr } from "./fr";
import { es } from "./es";
import { it } from "./it";
import { nl } from "./nl";
import { pl } from "./pl";
import { pt } from "./pt";
import { tr } from "./tr";
import { ru } from "./ru";

export type Lang = "de" | "en" | "fr" | "es" | "it" | "nl" | "pl" | "pt" | "tr" | "ru";

const H = (vb: string, body: string) =>
  `<svg class="flag" viewBox="${vb}" preserveAspectRatio="none" aria-hidden="true">${body}</svg>`;
const hStripes = (...c: string[]) =>
  H(`0 0 3 ${c.length}`, c.map((col, i) => `<rect y="${i}" width="3" height="1" fill="${col}"/>`).join(""));
const vStripes = (...c: string[]) =>
  H(`0 0 ${c.length} 2`, c.map((col, i) => `<rect x="${i}" width="1" height="2" fill="${col}"/>`).join(""));

export const LANGS: { code: Lang; name: string; flag: string; dict: Dict }[] = [
  { code: "de", name: "Deutsch", dict: de, flag: hStripes("#000", "#DD0000", "#FFCE00") },
  {
    code: "en",
    name: "English",
    dict: en,
    flag: H(
      "0 0 60 30",
      `<rect width="60" height="30" fill="#012169"/><path d="M0 0L60 30M60 0L0 30" stroke="#fff" stroke-width="6"/><path d="M0 0L60 30M60 0L0 30" stroke="#C8102E" stroke-width="2"/><path d="M30 0v30M0 15h60" stroke="#fff" stroke-width="10"/><path d="M30 0v30M0 15h60" stroke="#C8102E" stroke-width="6"/>`,
    ),
  },
  { code: "fr", name: "Français", dict: fr, flag: vStripes("#002395", "#FFFFFF", "#ED2939") },
  {
    code: "es",
    name: "Español",
    dict: es,
    flag: H("0 0 3 4", `<rect width="3" height="4" fill="#AA151B"/><rect y="1" width="3" height="2" fill="#F1BF00"/>`),
  },
  { code: "it", name: "Italiano", dict: it, flag: vStripes("#009246", "#FFFFFF", "#CE2B37") },
  { code: "nl", name: "Nederlands", dict: nl, flag: hStripes("#AE1C28", "#FFFFFF", "#21468B") },
  { code: "pl", name: "Polski", dict: pl, flag: hStripes("#FFFFFF", "#DC143C") },
  {
    code: "pt",
    name: "Português (BR)",
    dict: pt,
    flag: H(
      "0 0 20 14",
      `<rect width="20" height="14" fill="#009C3B"/><path d="M10 1.7L18.3 7 10 12.3 1.7 7z" fill="#FFDF00"/><circle cx="10" cy="7" r="3.4" fill="#002776"/>`,
    ),
  },
  {
    code: "tr",
    name: "Türkçe",
    dict: tr,
    flag: H(
      "0 0 30 20",
      `<rect width="30" height="20" fill="#E30A17"/><circle cx="11" cy="10" r="5" fill="#fff"/><circle cx="12.25" cy="10" r="4" fill="#E30A17"/><path d="M16.4 10l4.6-1.5-2.84 3.91V7.59L21 11.5z" fill="#fff"/>`,
    ),
  },
  { code: "ru", name: "Русский", dict: ru, flag: hStripes("#FFFFFF", "#0039A6", "#D52B1E") },
];

let current: Dict = en;
let currentCode: Lang = "en";

export function detectLang(): Lang {
  const nav = (navigator.language || "en").toLowerCase().slice(0, 2);
  return (LANGS.find((l) => l.code === nav)?.code ?? "en") as Lang;
}

export function setLang(code: Lang) {
  const l = LANGS.find((x) => x.code === code) ?? LANGS[1];
  current = l.dict;
  currentCode = l.code;
  document.documentElement.lang = l.code === "pt" ? "pt-BR" : l.code;
}

export function lang(): Lang {
  return currentCode;
}

export function t(key: Key, vars?: Record<string, string | number>): string {
  let s = current[key] ?? en[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v));
  return s;
}

export type { Key };
