---
category: web
---

:::problem
id: ctf-web-idor
title: One number away
difficulty: 1
tags: access control, idor
flag: CY{0n3_numb3r_aw4y}
--- prompt
You're logged in to Larkspur's billing portal as **alice**. Somewhere in the invoice API is an internal invoice that no customer should ever see. Find it.

:::widget idor-api
:::
--- hint
Change the invoice number in the request. Does the server check whose invoice it is?
--- hint
Invoice numbers aren't always consecutive. Keep counting past the last customer invoice.
--- solution
The API never checks ownership, so any logged-in user can read any invoice by changing the ID: an IDOR. Requesting `/api/invoices/1050` returns the internal test invoice and the flag. Turning on "Server checks ownership" shows the fix.
:::

:::problem
id: ctf-web-ssrf
title: Past the blocklist
difficulty: 2
tags: ssrf, cloud
flag: CY{d3c1m4l_1ps_d0dge_bl0ckl1sts}
--- prompt
The link-preview feature now has a **string blocklist** that rejects `169.254.169.254`, `127.0.0.1` and `localhost`. Set the server-side defence to **String blocklist**, then reach the cloud metadata service and read the role's credentials anyway.

:::widget ssrf
:::
--- hint
An IPv4 address is just a 32-bit number. How else can you write 169.254.169.254 in a URL?
--- hint
169 × 2²⁴ + 254 × 2¹⁶ + 169 × 2⁸ + 254 = ?
--- solution
Browsers and HTTP libraries accept an IPv4 address written as a single decimal number. `169.254.169.254` is `2852039166`, so `http://2852039166/latest/meta-data/iam/security-credentials/web-role` passes the string blocklist and still reaches the metadata service. Blocklists lose to alternate spellings; allowlists and IMDSv2 are the real fixes.
:::

:::problem
id: ctf-web-cookie
title: Crumbs
difficulty: 1
tags: cookies, encoding
flag: CY{c00k13s_4r3_us3r_1nput}
--- prompt
While testing Larkspur's staging site you notice this response header:

```
Set-Cookie: prefs=eyJ1c2VyIjoicGF0IiwidGhlbWUiOiJkYXJrIiwiZGVidWciOiJDWXtjMDBrMTNzXzRyM191czNyXzFucHV0fSJ9; Path=/; Secure
```

What is the application keeping in your browser?
--- hint
The value is Base64url (it uses `-` and `_`, and the padding was stripped).
--- hint
Add `=` padding until the length is a multiple of 4, then decode.
--- solution
The cookie is Base64url-encoded JSON, and the developers left a debug field in it. Anything stored client-side can be read and changed by the user, so never trust it, and never put secrets in it.
:::

:::problem
id: ctf-web-union
title: UNION station
difficulty: 2
tags: sql injection, union
flag: CY{un10n_s3l3ct_th3_s3cr3ts}
--- prompt
The product search is injectable. Somewhere in the database is a table that isn't about products or users. Find it and read the flag.

:::widget sql-injection
{"mode": "search"}
:::
--- hint
SQLite keeps a list of every table in `sqlite_master`. A UNION needs the same number of columns as the original query (two here).
--- hint
`x' UNION SELECT name, sql FROM sqlite_master--` shows every table and its columns.
--- solution
First list the schema: `x' UNION SELECT name, sql FROM sqlite_master--` reveals a `secrets` table with `note` and `flag` columns. Then `x' UNION SELECT note, flag FROM secrets--` returns the flag. Switching the lab to parameterised queries stops both steps.
:::

:::problem
id: ctf-web-jwt
title: Forge the crown
difficulty: 2
tags: jwt, authentication
flag: CY{w34k_k3ys_f0rg3_t0k3ns}
--- prompt
Larkspur's admin panel trusts a JSON Web Token. You have a valid token for **alice** (role `user`). Get the server to accept a token that says you're an admin.

:::widget jwt-lab
:::
--- hint
Simply editing the payload breaks the signature. What signs the token?
--- hint
If the HMAC secret is weak, you can crack it offline from the token you already have, then sign your own.
--- solution
Two routes work. Crack the weak HMAC secret offline (`secret123` falls to a small wordlist) and re-sign a payload with `role: admin`; or, if the server trusts the token's `alg` header, switch to `alg: none`. Either way the server accepts the forged admin token and shows the flag. Long random secrets and a pinned algorithm stop both.
:::

:::problem
id: ctf-web-client-check
title: Validated in the browser
difficulty: 2
tags: javascript, client-side validation
flag: CY{cl13nt_s1d3_ch3cks_4r3_d3c0r}
--- prompt
The admin login page checks the password in JavaScript before sending anything to the server:

```javascript
function checkAdmin(pw) {
  const expected = "fXIwYzNkXzNyNF9za2MzaGNfM2Qxc190bjMxbGN7WUM=";
  return btoa(pw.split("").reverse().join("")) === expected;
}
```

What password does it accept?
--- hint
Undo each step in reverse order: decode the Base64, then reverse the string.
--- hint
In the browser console, `atob(...)` decodes Base64.
--- solution
The check Base64-encodes the reversed password, so decoding `expected` and reversing the result gives the password, which is the flag. Anything checked only in the browser can be read and bypassed; real checks belong on the server.
:::
