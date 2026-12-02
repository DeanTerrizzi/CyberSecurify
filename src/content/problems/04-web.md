---
topic: web
---

:::problem
id: web-sqli-payload
title: Recognise the payload
difficulty: 1
tags: sql injection
--- prompt
A login form builds `SELECT * FROM users WHERE name = '<input>' AND pw_hash = '<hash>'`. Which username logs in as `admin` without the password (on a database where `--` starts a comment)?
--- choices
+ admin'--
- admin"
- admin OR 1=1
- <script>admin</script>
--- solution
`admin'--` closes the string and comments out the password check. The fix is a parameterised query, not filtering quotes.
:::

:::problem
id: web-union-columns
title: UNION columns
difficulty: 2
tags: sql injection, union
answer: 3
--- prompt
A vulnerable search runs `SELECT name, price, stock FROM products WHERE name LIKE '%<input>%'`. How many columns must a `UNION SELECT` payload return for the query to work?
--- solution
Both sides of a UNION must have the same number of columns: **3**. Attackers find the count with `ORDER BY n` or by adding NULLs until the error disappears.
:::

:::problem
id: web-xss-type
title: Which XSS?
difficulty: 1
tags: xss
--- prompt
A single-page app reads `location.hash` and writes it into the page with `innerHTML`, without any server involvement. What type of XSS is this?
--- choices
+ DOM-based XSS
- Stored XSS
- Reflected XSS
- Blind SQL injection
--- solution
The source (`location.hash`) and sink (`innerHTML`) are both in client-side JavaScript: **DOM-based** XSS. Use `textContent` or a sanitiser such as DOMPurify.
:::

:::problem
id: web-csp
title: CSP that helps
difficulty: 2
tags: xss, csp
--- prompt
Which Content-Security-Policy most effectively limits the damage of an injected inline script?
--- choices
+ script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'none'
- script-src * 'unsafe-inline'
- default-src 'self' 'unsafe-inline' 'unsafe-eval'
- No CSP, but a WAF
--- solution
Nonce-based `script-src` blocks injected inline scripts that lack the per-response nonce; `object-src 'none'` and `base-uri 'none'` close common bypasses. Anything with `'unsafe-inline'` lets injected scripts run.
:::

:::problem
id: web-samesite
title: SameSite cookies
difficulty: 2
tags: csrf, cookies
--- prompt
A session cookie is set with `SameSite=Lax`. Which cross-site request will still carry it?
--- choices
+ A top-level GET navigation, such as clicking a link to the site
- A cross-site POST form submission
- A cross-site fetch() with credentials
- An image loaded from another site
--- solution
**Lax** sends cookies on top-level GET navigations but not on cross-site POSTs, iframes, images or fetches. That's why state changes must never happen on GET.
:::

:::problem
id: web-idor-fix
title: Fixing IDOR
difficulty: 2
tags: access control, idor
--- prompt
`GET /api/invoices/{id}` returns any invoice to any logged-in user. What's the correct fix?
--- choices
+ On every request, check on the server that the current user is allowed to access that invoice (for example by scoping the query to their account)
- Replace numeric IDs with UUIDs and change nothing else
- Hide the invoice links in the UI
- Rate-limit the endpoint
--- solution
Authorisation must be enforced **server-side per object**. Unguessable IDs reduce enumeration but leak in URLs and logs; rate limiting slows but doesn't stop access.
:::

:::problem
id: web-ssrf-target
title: SSRF in the cloud
difficulty: 2
tags: ssrf, cloud
--- prompt
A URL-preview feature on an AWS instance fetches whatever URL users submit. Which target is most dangerous?
--- choices
+ http://169.254.169.254/latest/meta-data/iam/security-credentials/
- https://www.example.com/
- http://localhost:9 (discard service)
- ftp://ftp.example.org/
--- solution
The instance metadata service can return the role's **temporary credentials**. Require IMDSv2, allowlist destinations, and give instances minimal IAM permissions.
:::

:::problem
id: web-owasp-a01
title: OWASP Top 10:2025
difficulty: 1
tags: owasp
--- prompt
Which risk is A01 in the OWASP Top 10:2025?
--- choices
+ Broken Access Control
- Injection
- Software Supply Chain Failures
- Mishandling of Exceptional Conditions
--- solution
**Broken Access Control** stayed first and now includes SSRF. Software Supply Chain Failures is A03 and Mishandling of Exceptional Conditions is the new A10.
:::

:::problem
id: web-jwt-none
title: alg none
difficulty: 2
tags: jwt, authentication
--- prompt
A server accepts a JWT whose header says `{"alg": "none"}` and which has an empty signature. What's the root cause?
--- choices
+ The server lets the token choose its own verification algorithm instead of enforcing the expected one
- The token was expired
- HS256 is insecure
- JWTs can't be used for sessions
--- solution
Verification must **pin the algorithm and key** on the server. Letting the token's header decide enables `none` and algorithm-confusion attacks.
:::

:::problem
id: web-mass-assignment
title: One extra field
difficulty: 2
tags: api, mass assignment
--- prompt
`PATCH /api/me` with `{"display_name": "Pat", "role": "admin"}` makes Pat an administrator. Which OWASP API risk is this?
--- choices
+ Broken Object Property Level Authorization (mass assignment)
- Broken Object Level Authorization
- Unrestricted Resource Consumption
- Improper Inventory Management
--- solution
The endpoint lets a user write a **property** they shouldn't. Fix with per-role allowlists of writable fields.
:::

:::problem
id: web-path-traversal
title: Path traversal
difficulty: 2
tags: path traversal
--- prompt
A download endpoint serves `/var/app/files/` + the `name` parameter. Which value reads `/etc/passwd`?
--- choices
+ ../../../etc/passwd
- /var/app/files/passwd
- passwd%00.pdf
- %2Fetc
--- solution
Three `../` steps climb from `/var/app/files/` to `/`. Fix by resolving the full path and checking it stays inside the allowed directory, or by mapping IDs to files instead of using names.
:::

:::problem
id: web-cors
title: Dangerous CORS
difficulty: 3
tags: cors, same-origin policy
--- prompt
An API responds to any request with `Access-Control-Allow-Origin: <the request's Origin header>` and `Access-Control-Allow-Credentials: true`. What can an attacker's website do?
--- choices
+ Make authenticated requests with a visitor's cookies and read the responses, stealing their data
- Nothing, CORS only affects images
- Only send requests, not read responses
- Change the visitor's DNS settings
--- solution
Reflecting arbitrary origins **with credentials** disables the same-origin policy's protection for that API. Allowlist specific trusted origins instead.
:::

:::problem
id: web-review-open
title: Review this endpoint
difficulty: 3
tags: code review, interview
--- prompt
Review this Flask endpoint and list every security problem you see:

```python
@app.route("/report")
def report():
    name = request.args["name"]
    path = "/srv/reports/" + name
    os.system(f"pdftotext {path} /tmp/out.txt")
    return f"<h1>Report {name}</h1>" + open("/tmp/out.txt").read()
```
--- solution
- **No authentication or authorisation**: anyone can read any report.
- **Path traversal**: `name` can contain `../`.
- **Command injection**: `name` is interpolated into a shell command (`; curl …`). Use `subprocess.run([...])` without a shell, after validating the name.
- **Reflected XSS**: `name` and the report text are put into HTML unescaped.
- **Race condition and data leak**: a shared `/tmp/out.txt` can mix users' reports; use a unique temporary file.
- **Missing error handling**: a missing parameter or file raises a 500 with details.
:::
