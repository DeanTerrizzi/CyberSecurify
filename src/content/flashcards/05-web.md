---
id: web
title: Web Vulnerabilities
description: The web bug classes, how they work and the defences that actually fix them.
icon: Globe
---

Q: SQL injection: root cause and fix
A: Untrusted input changes a query's structure. Fix with **parameterised queries**, not escaping or blocklists.

Q: Reflected, stored and DOM XSS
A: The payload comes from the request (reflected), is saved and served to others (stored), or flows through client-side JavaScript only (DOM).

Q: XSS defences
A: Context-aware output encoding, frameworks that auto-escape, a strict **Content-Security-Policy**, and HttpOnly cookies.

Q: CSRF
A: Another site makes the victim's browser send a state-changing request with their cookies. Defend with **SameSite** cookies, anti-CSRF tokens and no state changes on GET.

Q: Same-origin policy
A: Pages may send requests to other origins but not read their responses. An origin is scheme + host + port.

Q: Dangerous CORS
A: Reflecting any Origin while allowing credentials lets any website read users' data from your API.

Q: SSRF
A: The server fetches attacker-chosen URLs, reaching internal services and cloud metadata credentials. Allowlist destinations; require IMDSv2.

Q: IDOR / BOLA
A: Changing an object ID returns someone else's data because the server doesn't check ownership. Authorise every object access server-side.

Q: Mass assignment
A: The API binds every request field to the object, so users set fields like `role`. Use explicit allowlists of writable fields.

Q: XXE
A: XML parsers resolving external entities read local files or make requests. Disable DTDs and external entities.

Q: Server-side template injection
A: User input rendered as a template (`{{7*7}}` gives 49) often leads to remote code execution.

Q: Insecure deserialisation
A: Turning untrusted bytes into objects with type-flexible formats (Java serialisation, pickle) can run code. Use plain data formats.

Q: Path traversal
A: `../` sequences escape the intended directory. Resolve the full path and confirm it stays inside the allowed root.

Q: Clickjacking
A: The site is framed invisibly to trick clicks. Prevent with CSP `frame-ancestors` or `X-Frame-Options`.

Q: HTTP request smuggling
A: Front-end and back-end disagree on request boundaries (Content-Length vs Transfer-Encoding), letting attackers hide requests. Normalise and reject ambiguous requests.

Q: Race conditions in web apps
A: Two simultaneous requests both pass a check before either updates state (double-spending a voucher). Fix with atomic operations and constraints.
