#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { auditCookieList, normaliseCookies, formatReport, ruleSummary } from "../src/index.js";

function usage() {
  console.log(`cookiecheck - audit Set-Cookie headers

usage:
  cookiecheck check <cookies.txt|cookies.json> [--json] [--fail-on-high]
  cookiecheck rules
`);
}

const stripBom = (t) => (typeof t === "string" && t.charCodeAt(0) === 0xfeff ? t.slice(1) : t);

function load(text) {
  const trimmed = stripBom(text).trim();
  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) throw new TypeError("a JSON file must contain an array");
    return { inputs: parsed, errors: [] };
  }
  const inputs = [];
  const errors = [];
  trimmed.split(/\r?\n/).forEach((line, i) => {
    const l = line.trim();
    if (l === "" || l.startsWith("#")) return;
    try {
      inputs.push(l.startsWith("{") ? JSON.parse(l) : l);
    } catch (err) {
      errors.push({ line: i + 1, error: err.message });
    }
  });
  return { inputs, errors };
}

const [, , command, ...rest] = process.argv;

if (command === "rules") {
  for (const r of ruleSummary()) console.log(`${r.id} ${r.severity.padEnd(6)} ${r.title}`);
  process.exit(0);
}

if (command !== "check" || rest.length === 0) {
  usage();
  process.exit(2);
}

const flags = new Set();
const positional = [];
for (const a of rest) {
  if (a.startsWith("--")) flags.add(a);
  else positional.push(a);
}

const target = positional[0];
if (!target) {
  usage();
  process.exit(2);
}

let text;
try {
  text = stripBom(readFileSync(target, "utf8"));
} catch (err) {
  console.error(`cookiecheck: cannot read ${target}: ${err.message}`);
  process.exit(2);
}

let report;
try {
  const { inputs, errors } = load(text);
  if (!inputs.length) throw new TypeError("no usable cookies found");
  const all = [];
  let n = 0;
  for (const inp of inputs) {
    try {
      for (const c of normaliseCookies(inp)) {
        n += 1;
        all.push({ ...c, label: `cookie-${n}` });
      }
    } catch {
      errors.push({ line: 0, error: "unparseable entry" });
    }
  }
  if (!all.length) throw new TypeError("no usable cookies found");
  report = { ...auditCookieList(all), file: target, parseErrors: errors };
} catch (err) {
  console.error(`cookiecheck: ${err.message}`);
  process.exit(2);
}

if (flags.has("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(formatReport(report));
}

process.exit(flags.has("--fail-on-high") && !report.pass ? 1 : 0);
