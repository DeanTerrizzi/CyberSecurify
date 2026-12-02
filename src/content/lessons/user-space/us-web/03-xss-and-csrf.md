---
id: xss-and-csrf
title: Cross-Site Scripting and Request Forgery
summary: Reflected, stored and DOM XSS, output encoding and CSP, and how CSRF abuses a logged-in browser, with SameSite and tokens to stop it.
minutes: 20
xp: 100
tags: xss, csrf, csp, samesite, web security
---

Two of the most common web vulnerabilities abuse the browser itself. **Cross-site scripting** gets the attacker's JavaScript running inside your site; **cross-site request forgery** gets a victim's browser to send requests on the attacker's behalf.

## Cross-site scripting (XSS)

If a page puts user input into HTML without encoding it, input like `<img src=x onerror=…>` becomes code running in the victim's browser, *inside your origin*. It can read the page, act as the user, and steal anything JavaScript can reach.

- **Reflected**: the payload comes from the request (a search term in the URL) and is echoed back.
- **Stored**: the payload is saved (a comment, a profile name) and served to everyone who views it.
- **DOM-based**: client-side JavaScript moves data from the URL into the page (`innerHTML`) without the server being involved.

:::widget xss-sandbox
:::

Defences, in order:

1. **Context-aware output encoding**: turn `<` into `&lt;` and friends when inserting data into HTML. Modern template engines and frameworks (React, Angular, Jinja) do this by default; trouble starts at their escape hatches (`dangerouslySetInnerHTML`, `|safe`, `innerHTML`).
2. **Content-Security-Policy** without `unsafe-inline`, so injected inline scripts and event handlers don't run even if encoding is missed.
3. `HttpOnly` cookies, so a successful XSS can't simply steal the session.

## Cross-site request forgery (CSRF)

Browsers attach a site's cookies to requests to that site, even when another site triggered them. So a page on `evil.example` can submit a hidden form to `bank.example/account/email`, and the bank sees a request carrying the victim's valid session cookie.

:::widget csrf
:::

Defences:

- **`SameSite` cookies**: `Lax` (the default in Chromium-based browsers) withholds cookies on cross-site POSTs; `Strict` withholds them on all cross-site requests.
- **Anti-CSRF tokens**: a secret value in each form that other sites can't read.
- Checking the `Origin` header, and never changing state with GET.

:::exercise
id: fix-xss
title: Encode output to stop XSS
--- prompt
`render_comment(author, text)` builds HTML for a comment. It's vulnerable to stored XSS. Fix it so both values are **HTML-encoded** (including quotes, since `author` goes inside an attribute). The output format must stay `<div class="comment" data-author="AUTHOR"><p>TEXT</p></div>`.
--- starter
def render_comment(author: str, text: str) -> str:
    return f'<div class="comment" data-author="{author}"><p>{text}</p></div>'
--- solution
import html

def render_comment(author: str, text: str) -> str:
    return f'<div class="comment" data-author="{html.escape(author, quote=True)}"><p>{html.escape(text, quote=True)}</p></div>'
--- tests
out = render_comment("alice", "Great turtle mug!")
assert out == '<div class="comment" data-author="alice"><p>Great turtle mug!</p></div>', "Normal comments must render unchanged"
evil = render_comment("bob", "<script>alert(document.cookie)</script>")
assert "<script>" not in evil and "&lt;script&gt;" in evil, "Script tags in the text must be encoded"
attr = render_comment('x" onmouseover="alert(1)', "hi")
assert 'onmouseover="alert(1)"' not in attr and "&quot;" in attr, "A quote must not break out of the attribute"
amp = render_comment("ann", "Tom & Jerry")
assert "Tom &amp; Jerry" in amp, "Ampersands are encoded too"
--- hint
Python's `html.escape(value, quote=True)` encodes `& < > " '`. Apply it to both values.
:::

:::quiz
Q: A forum saves a user's signature and shows it on every post they write. The signature contains a script that runs for every reader. Which type of XSS is this?
- Reflected
+ Stored
- DOM-based
E: The payload is stored on the server and served to everyone.

Q: Why doesn't an attacker's site need to read the bank's response to perform CSRF?
+ The attack works by causing a state change (like changing an email), not by reading data
- Browsers let any site read any response
- CSRF steals cookies directly
E: CSRF is "blind": the damage is the request itself.

Q: Which defences help against CSRF? (Select all that apply.)
+ SameSite=Lax or Strict session cookies
+ Anti-CSRF tokens in forms
+ Never changing state with GET requests
- HTML-encoding output
E: Output encoding is an XSS defence. CSRF needs cookie, token and method controls.
:::
