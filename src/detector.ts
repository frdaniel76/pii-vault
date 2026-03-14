/**
 * Stateless PII detector — no vaulting, no side effects.
 * Used by the pii_scan tool so the bot can decide whether to scrub.
 */

import {
  fresh,
  EMAIL,
  CREDIT_CARD,
  PHONE,
  API_KEY,
  BEARER,
  PEM_HEADER,
  CREDENTIALS,
  CONNECTION_STRING,
  IP_ADDRESS,
  UK_NINO,
  UK_POSTCODE,
  FILE_PATH,
} from "./patterns.js";

export interface ScanResult {
  has_pii: boolean;
  count: number;
  categories: string[];
}

function isPrivateIp(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) return false;
  const [a, b] = [parts[0]!, parts[1]!];
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

const CHECKS: Array<{ category: string; test: (text: string) => boolean }> = [
  { category: "api_key", test: (t) => fresh(API_KEY).test(t) || fresh(BEARER).test(t) },
  { category: "credential", test: (t) => fresh(CREDENTIALS).test(t) },
  { category: "pem", test: (t) => fresh(PEM_HEADER).test(t) },
  { category: "connection_str", test: (t) => fresh(CONNECTION_STRING).test(t) },
  { category: "email", test: (t) => fresh(EMAIL).test(t) },
  { category: "credit_card", test: (t) => fresh(CREDIT_CARD).test(t) },
  { category: "nino", test: (t) => fresh(UK_NINO).test(t) },
  {
    category: "phone",
    test: (t) => {
      const m = t.match(fresh(PHONE));
      return m !== null && m.length > 0;
    },
  },
  {
    category: "private_ip",
    test: (t) => {
      for (const m of t.matchAll(fresh(IP_ADDRESS))) {
        if (isPrivateIp(m[0])) return true;
      }
      return false;
    },
  },
  { category: "postcode", test: (t) => fresh(UK_POSTCODE).test(t) },
  { category: "file_path", test: (t) => fresh(FILE_PATH).test(t) },
];

export function scan(text: string): ScanResult {
  const categories: string[] = [];
  let count = 0;

  for (const { category, test } of CHECKS) {
    if (test(text)) {
      categories.push(category);
      // count matches per category
      let n = 0;
      switch (category) {
        case "api_key":
          n =
            (text.match(fresh(API_KEY))?.length ?? 0) +
            (text.match(fresh(BEARER))?.length ?? 0);
          break;
        case "credential":
          n = text.match(fresh(CREDENTIALS))?.length ?? 0;
          break;
        case "pem":
          n = text.match(fresh(PEM_HEADER))?.length ?? 0;
          break;
        case "connection_str":
          n = text.match(fresh(CONNECTION_STRING))?.length ?? 0;
          break;
        case "email":
          n = text.match(fresh(EMAIL))?.length ?? 0;
          break;
        case "credit_card":
          n = text.match(fresh(CREDIT_CARD))?.length ?? 0;
          break;
        case "nino":
          n = text.match(fresh(UK_NINO))?.length ?? 0;
          break;
        case "phone":
          n = text.match(fresh(PHONE))?.length ?? 0;
          break;
        case "private_ip":
          n = [...text.matchAll(fresh(IP_ADDRESS))].filter((m) => isPrivateIp(m[0])).length;
          break;
        case "postcode":
          n = text.match(fresh(UK_POSTCODE))?.length ?? 0;
          break;
        case "file_path":
          n = text.match(fresh(FILE_PATH))?.length ?? 0;
          break;
      }
      count += n;
    }
  }

  return { has_pii: categories.length > 0, count, categories };
}
