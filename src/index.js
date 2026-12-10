// Audit Set-Cookie headers offline before they ship.
//
// Cookies fail in boring, repeatable ways: a session cookie without Secure that
// leaks over HTTP, no HttpOnly so any XSS becomes session theft, SameSite unset
// so the browser defaults do the deciding, a Domain starting with a dot that
// shares the cookie with every subdomain, and a session identifier with a
// year-long Max-Age.
//
// It reads header strings you paste in. It cannot see whether the cookie holds
// a session, whether HSTS is on, or what the browser does with it. The README
// says so.

const SESSION_HINT = /(sess|token|auth|sid|jwt|session|login|remember)/i;

function splitCookies(header) {
  if (Array.isArray(header)) return header.map(String);
  if (typeof header !== "string") return [];
  const out = [];
  let cur = "";
  let inExpires = false;
  for (const part of header.split(";")) {
    const t = part.trim();
    if (/^expires\s*=/i.test(t)) {
      // Expires=Wed, 21 Oct 2015 07:28:00 GMT contains a comma + semicolon trap.
      // Re-join: an Expires value always contains a comma; keep consuming.
      cur += (cur ? ";" : "") + part;
      inExpires = !/,/.test(t);
      if (!inExpires) {
        // handled below when next part processed
      }
      continue;
    }
    if (inExpires) {
      cur += ";" + part;
      if (/,/.test(part)) inExpires = false;
      continue;
    }
    if (/^(Domain|Path|Expires|Max-Age|Secure|HttpOnly|SameSite|Partitioned)\s*(=|$)/i.test(t) && cur) {
      cur += ";" + part;
    } else {
      if (cur) out.push(cur.trim());
      cur = part.trim();
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

export function parseSetCookie(header) {
  const raws = splitCookies(header);
  return raws.map((raw) => {
    const segments = [];
    let current = "";
    let inDate = false;
    // Simpler: split on ; but re-join Expires date comma part already handled above.
    for (const seg of raw.split(";")) {
      const t = seg.trim();
      if (/^expires\s*=/i.test(t) && !/,/.test(t)) {
        current += (current ? ";" : "") + seg;
        inDate = true;
        continue;
      }
      if (inDate) {
        current += ";" + seg;
        inDate = false;
        segments.push(current.trim());
        current = "";
        continue;
      }
      segments.push(t);
    }
    if (current.trim()) segments.push(current.trim());
    const [nameValue, ...attrs] = segments;
    const eq = nameValue.indexOf("=");
    const name = eq === -1 ? nameValue.trim() : nameValue.slice(0, eq).trim();
    const value = eq === -1 ? "" : nameValue.slice(eq + 1).trim();
    const flags = {};
    for (const a of attrs) {
      const i = a.indexOf("=");
      if (i === -1) flags[a.trim().toLowerCase()] = true;
      else flags[a.slice(0, i).trim().toLowerCase()] = a.slice(i + 1).trim();
    }
    return { name, value, flags, raw };
  });
}

export function normaliseCookies(input) {
  if (typeof input === "string" || Array.isArray(input)) {
    return parseSetCookie(input).map((c, i) => ({ label: `cookie-${i + 1}`, ...c }));
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new TypeError("cookie input must be a header string, array, or object");
  if (typeof input.header === "string" || Array.isArray(input.header)) {
    const label = typeof input.label === "string" ? input.label : "headers";
    return parseSetCookie(input.header).map((c, i) => ({ label: `${label}#${i + 1}`, ...c }));
  }
  if (typeof input.name === "string") {
    const single = parseSetCookie(`${input.name}=${input.value ?? ""}${input.attrs ? "; " + input.attrs : ""}`)[0];
    return [{ label: input.label ?? input.name, ...single }];
  }
  throw new TypeError("cookie object needs header or name");
}

const WEIGHT = { high: 10, medium: 5, low: 2 };

export const RULES = [
  {
    id: "K001",
    severity: "high",
    title: "Session cookie without Secure",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => SESSION_HINT.test(c.name) && !c.flags.secure);
      if (!bad.length) return null;
      return bad.map((c) => c.label).join(", ");
    },
    fix: "Add Secure so the cookie never travels over HTTP; without it one redirect or mixed-content request leaks the session.",
  },
  {
    id: "K002",
    severity: "high",
    title: "Session cookie without HttpOnly",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => SESSION_HINT.test(c.name) && !c.flags.httponly);
      if (!bad.length) return null;
      return bad.map((c) => c.label).join(", ");
    },
    fix: "Add HttpOnly unless JavaScript must read the cookie; without it any XSS becomes full session theft.",
  },
  {
    id: "K003",
    severity: "medium",
    title: "SameSite missing or None without Secure",
    test(ctx) {
      const bad = [];
      for (const c of ctx.cookies) {
        const ss = typeof c.flags.samesite === "string" ? c.flags.samesite.toLowerCase() : null;
        if (ss === null) bad.push(`${c.label} (missing)`);
        else if (ss === "none" && !c.flags.secure) bad.push(`${c.label} (None without Secure)`);
      }
      return bad.length ? bad.slice(0, 6).join(", ") : null;
    },
    fix: "Set SameSite=Lax by default (Strict for high-value sessions); None requires Secure and opts into third-party sending.",
  },
  {
    id: "K004",
    severity: "medium",
    title: "Overly broad Domain",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => typeof c.flags.domain === "string" && c.flags.domain.trim().startsWith("."));
      if (!bad.length) return null;
      return bad.map((c) => `${c.label} (Domain=${c.flags.domain.trim()})`).join(", ");
    },
    fix: "Scope Domain to the exact host; a leading dot shares the cookie with every subdomain, including the least trusted one.",
  },
  {
    id: "K005",
    severity: "medium",
    title: "Session cookie with year-long persistence",
    test(ctx) {
      const bad = [];
      for (const c of ctx.cookies) {
        if (!SESSION_HINT.test(c.name)) continue;
        const maxAge = c.flags["max-age"] !== undefined ? Number(c.flags["max-age"]) : null;
        if (maxAge !== null && Number.isFinite(maxAge) && maxAge > 15552000) bad.push(`${c.label} (Max-Age=${c.flags["max-age"]})`);
      }
      return bad.length ? bad.join(", ") : null;
    },
    fix: "Keep session lifetimes short with sliding renewal; a year-long session id is a year-long window after any leak.",
  },
  {
    id: "K006",
    severity: "low",
    title: "Cookie value looks like a placeholder",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => /^(test|example|changeme|xxx+|123+)$/i.test(c.value.replace(/["']/g, "")));
      if (!bad.length) return null;
      return bad.map((c) => c.label).join(", ");
    },
    fix: "A placeholder value in a shipped header means the real value was never wired; check for TODO before release.",
  },
  {
    id: "K007",
    severity: "low",
    title: "__Host- prefix misused",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => {
        if (!c.name.startsWith("__Host-")) return false;
        if (!c.flags.secure) return true;
        if (typeof c.flags.domain === "string") return true;
        if (typeof c.flags.path === "string" && c.flags.path !== "/") return true;
        return false;
      });
      if (!bad.length) return null;
      return bad.map((c) => c.label).join(", ");
    },
    fix: "__Host- requires Secure, no Domain, and Path=/; anything else makes the prefix a lie the browser ignores.",
  },
  {
    id: "K008",
    severity: "low",
    title: "Partitioned without Secure",
    test(ctx) {
      const bad = ctx.cookies.filter((c) => c.flags.partitioned && !c.flags.secure);
      if (!bad.length) return null;
      return bad.map((c) => c.label).join(", ");
    },
    fix: "Partitioned (CHIPS) requires Secure; without it the attribute is dropped and the cookie is unpartitioned.",
  },
];

export function auditCookies(input) {
  return auditCookieList(normaliseCookies(input));
}

export function auditCookieList(cookies) {
  const ctx = { cookies };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "cookiecheck/report/v1",
    cookies: cookies.length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `cookiecheck ${report.schema} cookies=${report.cookies}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
