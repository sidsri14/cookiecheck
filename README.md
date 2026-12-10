# cookiecheck

Audit `Set-Cookie` headers for the flags that get forgotten under deadline: a
session cookie without `Secure` that leaks over HTTP, no `HttpOnly` so any XSS
becomes session theft, `SameSite` unset so the browser decides, a leading-dot
`Domain` that shares the cookie with every subdomain, and a year-long session.

These are declaration facts from the header text, not traffic analysis — the
report names what is declared, line by line.

## Run

Node 20+, no dependencies:

```sh
node bin/cookiecheck.js check <cookies.txt|cookies.json>
node bin/cookiecheck.js check <file> --json --fail-on-high
node bin/cookiecheck.js rules
```

One header per line; `#` comments and blanks ignored. JSON arrays accepted.

## Rules

| id | severity | fires when |
|---|---|---|
| K001 | high | session-named cookie without `Secure` |
| K002 | high | session-named cookie without `HttpOnly` |
| K003 | medium | `SameSite` missing, or `None` without `Secure` |
| K004 | medium | `Domain` starts with `.` |
| K005 | medium | session cookie `Max-Age` over 180 days |
| K006 | low | value looks like `test`/`example`/`changeme` |
| K007 | low | `__Host-` without `Secure` + no-Domain + `Path=/` |
| K008 | low | `Partitioned` without `Secure` |

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/cookiecheck.js check examples/clean.txt
cookiecheck cookiecheck/report/v1 cookies=2
score=100 high=0 medium=0 low=0 pass=true
no findings

$ node bin/cookiecheck.js check examples/sloppy.txt
score=68 high=2 medium=2 low=1 pass=false
HIGH   K001 cookie-1, cookie-2, cookie-3 — no Secure
HIGH   K002 cookie-1, cookie-2, cookie-3 — no HttpOnly
MEDIUM K003 cookie-1 (missing), cookie-2 (None w/o Secure), cookie-3 (missing)
MEDIUM K004 cookie-2 (Domain=.example.com)
LOW    K006 cookie-3 — placeholder value
```

## Tests

```sh
npm test
```

17 tests cover flag parsing (case-insensitive), input shapes (string, array,
header/label/name objects), each rule's firing and non-firing case, placeholder
and `__Host-` edge cases, multi-cookie aggregation, scoring and formatting. One
failed first because my expectation was wrong, not the code: `SameSite=None`
*with* `Secure` is valid, so the test now asserts that pair passes while
`None`-without-`Secure` still fires.

## Limits

- Reads header text only; it cannot tell whether a cookie holds a session, a
  preference, or analytics noise beyond its name.
- No traffic or browser behaviour: `Secure` on an HTTP-only site and HSTS state
  are invisible here.
- `Expires` dates are not validated; only `Max-Age` magnitude is judged.
- Name heuristics (`sess`, `token`, `auth`) decide what counts as a session —
  a session cookie named `id` is invisible, and a preference named `token` is
  flagged, deliberately, so a human confirms.
- A clean report means the declarations have no obvious mistake, not that the
  session management is correct.

## License

MIT
