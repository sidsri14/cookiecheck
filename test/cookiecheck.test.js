import test from "node:test";
import assert from "node:assert/strict";
import {
  parseSetCookie,
  normaliseCookies,
  auditCookies,
  auditCookieList,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const hit = (input, id) => auditCookies(input).findings.filter((f) => f.rule === id).length;

const good = () => "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax";

const cfg = (over = {}) => ({
  name: "sessionid",
  value: "abc123",
  ...over,
});

test("a healthy cookie produces no findings", () => {
  const report = auditCookies(good());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("parseSetCookie reads flags case-insensitively", () => {
  const [c] = parseSetCookie("sid=x; path=/; SECURE; httponly; samesite=Strict");
  assert.equal(c.name, "sid");
  assert.equal(c.flags.secure, true);
  assert.equal(c.flags.httponly, true);
  assert.equal(c.flags.samesite, "Strict");
});

test("normaliseCookies accepts strings, arrays and objects", () => {
  assert.equal(normaliseCookies(good()).length, 1);
  assert.equal(normaliseCookies([good(), good()]).length, 2);
  assert.equal(normaliseCookies({ header: good(), label: "h" })[0].label, "h#1");
  assert.equal(normaliseCookies({ name: "a", value: "b" })[0].name, "a");
  assert.throws(() => normaliseCookies(null), TypeError);
  assert.throws(() => normaliseCookies({}), TypeError);
});

test("K001 flags session cookies without Secure", () => {
  assert.equal(hit("sessionid=x; Path=/; HttpOnly; SameSite=Lax", "K001"), 1);
  assert.equal(hit("pref=light; Path=/", "K001"), 0);
});

test("K002 flags session cookies without HttpOnly", () => {
  assert.equal(hit("authtoken=x; Path=/; Secure; SameSite=Lax", "K002"), 1);
  assert.equal(hit(good(), "K002"), 0);
});

test("K003 flags missing SameSite and None without Secure", () => {
  assert.equal(hit("sid=x; Path=/; Secure; HttpOnly", "K003"), 1);
  assert.equal(hit("sid=x; Path=/; HttpOnly; SameSite=None", "K003"), 1);
  assert.equal(hit("sid=x; Path=/; Secure; HttpOnly; SameSite=None", "K003"), 0);
  assert.equal(hit(good(), "K003"), 0);
});

test("K004 flags leading-dot Domain", () => {
  assert.equal(hit("sid=x; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax", "K004"), 1);
  assert.equal(hit(good(), "K004"), 0);
});

test("K005 flags year-long session persistence", () => {
  assert.equal(hit("sessionid=x; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000", "K005"), 1);
  assert.equal(hit("sessionid=x; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600", "K005"), 0);
  assert.equal(hit("pref=a; Path=/; Max-Age=31536000", "K005"), 0);
});

test("K006 flags placeholder values", () => {
  assert.equal(hit("sid=test; Path=/; Secure; HttpOnly; SameSite=Lax", "K006"), 1);
  assert.equal(hit(good(), "K006"), 0);
});

test("K007 flags misused __Host- prefix", () => {
  assert.equal(hit("__Host-sid=x; Path=/; Secure; HttpOnly; SameSite=Lax", "K007"), 0);
  assert.equal(hit("__Host-sid=x; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax", "K007"), 1);
  assert.equal(hit("__Host-sid=x; Path=/app; Secure; HttpOnly; SameSite=Lax", "K007"), 1);
});

test("K008 flags Partitioned without Secure", () => {
  assert.equal(hit("sid=x; Path=/; Partitioned; SameSite=None; Secure", "K008"), 0);
  assert.equal(hit("sid=x; Path=/; Partitioned", "K008"), 1);
});

test("one cookie can raise several findings", () => {
  const report = auditCookies("sessionid=x; Path=/");
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("K001"));
  assert.ok(rules.includes("K002"));
  assert.equal(report.pass, false);
});

test("auditCookieList aggregates pre-normalised cookies", () => {
  const report = auditCookieList(normaliseCookies(["sessionid=x; Path=/", good()]));
  assert.equal(report.cookies, 2);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the cookie and the fix", () => {
  const text = formatReport(auditCookies("sessionid=x; Path=/"));
  assert.match(text, /K001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["K001", "K002", "K003", "K004", "K005", "K006", "K007", "K008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditCookies(42), TypeError);
  assert.throws(() => normaliseCookies(null), TypeError);
});
