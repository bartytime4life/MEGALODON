# MISP's December 2026 security fixes, checked against MEGALODON

MISP published about 40 `fix: [security]` commits between Dec 6 and Dec 18,
2026 (read from the MISP repository's history on Dec 19). Most are about
MISP's multi-user model: organisations, sharing groups, roles and sync
accounts. MEGALODON's HUD has one operator and no sharing model, so those do
not apply. The rest describe kinds of web bug that could exist in any local
dashboard. Each was checked against the HUD (`megalodon/dashboard.py`) and the
fleet listener (`megalodon/fleet.py`). None needed a change.

| MISP fix (kind of bug) | Where MEGALODON stands |
| --- | --- |
| State-changing actions reachable by GET (Dec 7) | No GET route in `DashboardHandler.do_GET` starts, refreshes, writes or deletes anything. The POST routes check that `Origin` equals `http://<Host>`. |
| Compressed request bodies accepted (Dec 10) | Every HUD POST route refuses `Content-Encoding` and `Transfer-Encoding`. The fleet listener never decompresses, so a compressed body fails as JSON. |
| Escaping ids in inline event handlers (Dec 17) | The HUD's Content-Security-Policy allows scripts only from its own origin (`script-src 'self'`), so inline handlers do not run. The HUD builds data into the page with DOM text, not markup. |
| A rate limit bypassed by URL case or request type (Dec 17) | Routes match exact, case-sensitive paths, and sign-in is checked before any route except `/healthz` and the sign-in page itself. |
| Login and OTP attempts limited per address, not per account (Dec 10, Dec 17) | One counter for the whole HUD: 5 failures lock both the HTTP Basic and the sign-in form for 30 seconds, from any address. |
| Password-reset links built from the request's Host (Dec 10) | The HUD sends no links anywhere. A request with an unexpected Host is refused before routing. |
| A crafted YARA comment stalling an export (Dec 10) | MEGALODON never parses YARA text itself. Your own rules are compiled only inside the file-inspection sandbox. |

This is a reading of the code, not a penetration test. It covers the HUD and
the fleet listener as they stood on Dec 19 2026.
