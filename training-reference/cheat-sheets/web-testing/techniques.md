# Web Testing Techniques Cheat Sheet

Web application testing is a structured review of how a site or API handles identity, sessions, authorization, input, configuration, and business rules. This sheet is a methodology reference for authorized assessments. It follows the categories in the OWASP Web Security Testing Guide (WSTG).

> Test only applications you own or are explicitly authorized to assess. Stay inside the written scope, use agreed test accounts, and avoid actions that could disrupt production systems.

## Contents

- [Before testing](#before-testing)
- [Testing workflow](#testing-workflow)
- [Information gathering](#information-gathering)
- [Configuration and deployment](#configuration-and-deployment)
- [Identity, authentication, and sessions](#identity-authentication-and-sessions)
- [Authorization](#authorization)
- [Input validation](#input-validation)
- [Error handling and cryptography](#error-handling-and-cryptography)
- [Business logic](#business-logic)
- [Client-side testing](#client-side-testing)
- [API testing](#api-testing)
- [Tools](#tools)
- [Evidence and reporting](#evidence-and-reporting)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Before testing

Confirm these items before sending test traffic:

- Written authorization and scope: domains, apps, APIs, accounts, and excluded systems
- Rules of engagement: hours, rate limits, denial-of-service restrictions, and data handling
- Test accounts for each role that matters: anonymous, user, privileged user, admin
- A way to capture requests and responses
- A contact path if testing causes an incident

Prefer a staging environment that matches production. If production testing is required, keep request volume low and avoid destructive actions unless the engagement explicitly allows them.

## Testing workflow

1. **Map** the application: hosts, paths, roles, entry points, and technologies.
2. **Prioritize** features that handle money, identity, personal data, or admin actions.
3. **Test** one control at a time with a clear expected result.
4. **Verify** findings manually. Scanner output is a lead, not a conclusion.
5. **Record** the request, response, account, timestamp, and impact.
6. **Retest** after a fix.

Automated tools help with breadth. Manual testing is still required for authorization, workflow, and business-logic issues.

## Information gathering

Goal: understand what the application exposes before testing individual controls.

| Technique | What to collect |
|-----------|-----------------|
| Browse as a normal user | Main features, roles, and workflows |
| Review public content | Docs, robots.txt, sitemap, comments, and metadata |
| Search-engine review | Indexed hosts, documents, and leftover pages |
| Identify entry points | Forms, uploads, APIs, headers, cookies, and WebSockets |
| Fingerprint the stack | Server, framework, libraries, and third-party services |
| Map architecture | CDN, WAF, identity provider, storage, and backend APIs |

Useful first checks:

```bash
curl -I https://app.example.com
curl -s https://app.example.com/robots.txt
curl -s https://app.example.com/sitemap.xml
```

Record technologies only as observations. Version banners can be wrong or incomplete.

See [google-dorks.md](./google-dorks.md) for scoped search-engine review.

## Configuration and deployment

Goal: find unsafe defaults, leftover files, and weak transport or platform settings.

Review:

- HTTP to HTTPS redirects and HSTS
- TLS certificate validity and protocol support
- Security headers such as `Content-Security-Policy`, `X-Content-Type-Options`, and `Referrer-Policy`
- Directory listings and unreferenced backup or archive files
- Default or sample applications left on the server
- Admin interfaces exposed to the internet
- Unnecessary HTTP methods
- Cloud storage buckets or static hosting tied to the app
- Subdomains that no longer point at a controlled service

```bash
curl -I https://app.example.com
curl -I http://app.example.com
```

A missing header is not automatically a high-severity finding. Judge it against the application's actual risk.

## Identity, authentication, and sessions

### Identity management

Check how accounts are created, named, and assigned roles.

- Can an attacker enumerate valid usernames from login, reset, or registration messages?
- Are usernames predictable?
- Can a user self-assign a privileged role during registration?
- Are unused or default accounts still present?

### Authentication

Check how the application proves identity.

- Are credentials sent only over TLS?
- Are default credentials still accepted on in-scope systems?
- Is there a lockout, delay, or other control against password guessing?
- Can authentication be skipped by requesting an internal URL directly?
- Are password reset and change flows bound to the correct user and a short-lived token?
- Are MFA and recovery paths as strong as the primary login path?

Use only approved test accounts. Do not spray passwords against production users.

### Session management

Inspect cookies and session lifecycle in browser developer tools or a proxy.

| Check | Expected result |
|-------|-----------------|
| `Secure` | Session cookies are sent only over HTTPS |
| `HttpOnly` | Script cannot read the session cookie |
| `SameSite` | Cross-site requests do not automatically send the cookie unless required |
| Logout | Server-side session is invalidated |
| Timeout | Idle and absolute timeouts match the application's risk |
| Session ID | A new session is issued after login |
| CSRF defenses | State-changing requests require an anti-CSRF control or equivalent |

Also check whether session identifiers appear in URLs, logs, or referrer headers.

## Authorization

Authorization bugs are often more serious than missing headers because they expose another user's data or actions.

Test with at least two accounts:

1. Log in as user A and record object IDs, URLs, and API calls.
2. Replay those requests as user B.
3. Repeat as a lower-privileged user against admin functions.
4. Repeat without authentication.

Look for:

- Direct object references that return another user's records
- Hidden admin URLs that work without the admin role
- Forced browsing to pages that the UI does not link
- Horizontal access: user A reading or changing user B's data
- Vertical access: a normal user performing an admin action
- Missing checks on API endpoints that the web UI appears to protect

Change one identifier or role at a time so the result is easy to interpret.

## Input validation

Every entry point needs review: query strings, path segments, form fields, JSON bodies, headers, cookies, file uploads, and client-side storage that the server later trusts.

High-level test questions:

- Does the server validate type, length, format, and range?
- Is validation enforced on the server, not only in the browser?
- Are unexpected fields ignored or rejected?
- Are uploaded files checked for type, size, and storage location?
- Does the application encode output for the context where data is rendered?
- Are database, OS, LDAP, or template operations parameterized or otherwise safely constructed?

Common weakness classes to cover during authorized testing:

| Class | What can go wrong |
|-------|-------------------|
| Cross-site scripting | Untrusted data is rendered as active content |
| SQL or query injection | Untrusted data changes a backend query |
| Command or template injection | Untrusted data reaches an interpreter |
| Path traversal | Untrusted data selects files outside the intended directory |
| Server-side request forgery | The server fetches an attacker-chosen URL |
| XML or deserialization issues | Untrusted structured data is parsed unsafely |
| File upload abuse | A dangerous file is stored or executed |

Confirm impact with the minimum proof the engagement allows. Do not dump databases, read unrelated files, or pivot to other systems.

## Error handling and cryptography

### Error handling

- Trigger ordinary failures: missing parameters, invalid IDs, expired sessions.
- Check whether responses leak stack traces, framework versions, SQL errors, or internal hostnames.
- Confirm that users see a generic error while operators still get useful logs.

### Cryptography and transport

- Sensitive pages and APIs use HTTPS.
- Certificates match the hostname and are not expired.
- Passwords are stored with a modern password hash, not reversible encryption or a fast general-purpose hash.
- Tokens and reset links are unguessable and expire.
- Sensitive data is not stored in localStorage, URLs, or logs without a clear need.

## Business logic

Business-logic flaws are application-specific. Scanners rarely find them.

Walk the real workflow and ask:

- Can steps be skipped or reordered?
- Can a price, quantity, role, or status be changed by the client?
- Can a coupon, refund, or transfer be replayed?
- Can one user complete another user's workflow?
- Are rate limits and quotas enforced on the server?
- Does the application trust hidden fields, client-side totals, or JavaScript checks?

Test the happy path first, then one unexpected but realistic variation at a time.

## Client-side testing

Review what the browser is asked to trust.

- JavaScript files and source maps that expose internal endpoints or secrets
- DOM updates that insert untrusted data into the page
- `postMessage` handlers that accept messages from any origin
- CORS responses that allow untrusted origins to read authenticated data
- Clickjacking protections such as `frame-ancestors` or `X-Frame-Options`
- Browser storage of tokens or personal data

Client-side controls can improve user experience. They are not a substitute for server-side checks.

## API testing

APIs need the same identity, authorization, and input checks as the web UI, plus a few extras:

- Inventory endpoints from documentation, the UI, and proxy history
- Test each method the endpoint accepts
- Check object-level and function-level authorization
- Review mass assignment: extra JSON fields that change role or status
- Check rate limits on login, search, and expensive operations
- Confirm that verbose errors and debug routes are disabled
- Review GraphQL introspection and query depth if GraphQL is in scope

Use the same test accounts and evidence standards as the rest of the assessment.

## Tools

| Tool | Typical use |
|------|-------------|
| Browser developer tools | Cookies, storage, headers, and client-side behavior |
| Burp Suite or OWASP ZAP | Intercept, replay, and compare requests |
| `curl` | Quick header, redirect, and TLS checks |
| Nikto | Baseline web-server configuration checks |
| OWASP WSTG | Test catalog and reporting structure |

See the [Nikto cheat sheet](./nikto.md) for scanner commands.

Configure the proxy to stay in scope. Disable automatic scanning against production unless the engagement allows it.

## Evidence and reporting

For each finding, record:

- Title and affected URL or endpoint
- Account and role used
- Request and response excerpts with secrets redacted
- Why the behavior is unexpected
- Impact in business terms
- Reproduction notes sufficient for the owner to retest
- Suggested fix

Separate confirmed issues from observations. A version banner, missing header, or public login page may be informational unless it creates a real risk.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Testing without written scope | Confirm domains, accounts, and excluded actions first |
| Trusting scanner output | Reproduce and verify each finding |
| Testing only as an admin | Repeat checks as a normal user and as an anonymous user |
| Ignoring APIs behind the UI | Proxy the application and inventory every endpoint |
| Changing many parameters at once | Change one condition at a time |
| Stopping at authentication | Continue through authorization and business logic |
| Leaving test data or accounts behind | Clean up according to the engagement plan |

## Resources

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP WSTG v4.2 web application security testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP API Security Project](https://owasp.org/www-project-api-security/)
- [OWASP ZAP](https://www.zaproxy.org/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [Google dorks cheat sheet](./google-dorks.md)
- [Nikto cheat sheet](./nikto.md)
