# SQL Injection Cheat Sheet

SQL injection happens when untrusted data becomes part of a SQL statement and changes the query's logic. This sheet covers impact, where the bug appears, how to review for it in authorized assessments, and how to prevent it. For SQLite query basics, see the [SQLite Pocket Reference](./sqlite.md). For broader web-testing workflow, see [Web Testing Techniques](../web-testing/techniques.md).

> Test only applications and databases you own or are explicitly authorized to assess. Stay inside the written scope, use test accounts, and do not extract or modify production data beyond what the engagement allows.

## Contents

- [What SQL injection is](#what-sql-injection-is)
- [Impact](#impact)
- [Where it appears](#where-it-appears)
- [Unsafe and safe query patterns](#unsafe-and-safe-query-patterns)
- [Authorized review workflow](#authorized-review-workflow)
- [Code review checks](#code-review-checks)
- [Application testing checks](#application-testing-checks)
- [Database hardening](#database-hardening)
- [Detection and logging](#detection-and-logging)
- [Prevention checklist](#prevention-checklist)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## What SQL injection is

A SQL injection flaw exists when an application builds a query by mixing trusted SQL syntax with untrusted values. If those values can change the structure of the statement, the database may run logic the developer did not intend.

Untrusted data can come from:

- Query strings, form fields, headers, and cookies
- JSON or XML API bodies
- File names, search boxes, and sort controls
- Data stored earlier and later reused in a query
- Messages from another service, directory, or queue

The root cause is query construction, not the presence of a quote character. Encoding, client-side checks, and a WAF can reduce exposure, but they do not replace safe query APIs.

Related issues include injection into ORM query languages such as HQL or JPQL, and NoSQL query injection. The same rule applies: keep query structure separate from data.

## Impact

Impact depends on the database engine, the application's privileges, and which query is affected.

| Possible impact | Why it matters |
|-----------------|----------------|
| Read extra rows | Confidential records can leak |
| Change or delete data | Integrity and availability suffer |
| Bypass an application check | Login, authorization, or workflow logic can fail open |
| Reach other schemas or admin functions | A low-privilege app account may still be too powerful |
| Interact with the database host | Some engines expose file or OS features to privileged accounts |

A finding is more severe when the query runs as a privileged database user, returns sensitive fields, or can modify data.

## Where it appears

Review every place the application builds SQL or an ORM query:

| Location | Typical risk |
|----------|--------------|
| Login and search forms | User text is inserted into `WHERE` clauses |
| Numeric IDs in URLs | Identifiers are concatenated instead of bound |
| Sort and filter controls | Column names or sort direction are taken from the client |
| Reporting screens | Dynamic table or column lists are assembled as strings |
| Admin tools | Convenience queries skip the normal data-access layer |
| Background jobs | Stored values are trusted because they came from the database |
| Legacy scripts | One-off SQL is built outside the main framework |

Second-order injection is the stored-data case: a value is saved safely, then later concatenated into a different query. Review both write paths and later read paths.

## Unsafe and safe query patterns

Unsafe code concatenates untrusted values into SQL:

```python
# Unsafe: the value can change the statement
query = "SELECT id, email FROM users WHERE username = '" + username + "'"
cursor.execute(query)
```

Safe code keeps the statement fixed and binds values:

```python
# Safe: the driver sends the value separately from the SQL
cursor.execute(
    "SELECT id, email FROM users WHERE username = ?",
    (username,),
)
```

The same pattern exists in other stacks: prepared statements, parameterized ORM queries, and named bind variables. Concatenating a value after escaping it by hand is still fragile. Prefer the database API.

Placeholders bind values only. They do not bind table names, column names, or keywords such as `ASC` and `DESC`. For those, map the client choice to a fixed allow-list:

```python
sort_columns = {
    "name": "username",
    "created": "created_at",
}
column = sort_columns.get(requested_sort)
if column is None:
    raise ValueError("unsupported sort field")

direction = "DESC" if requested_order == "desc" else "ASC"
sql = f"SELECT id, username FROM users ORDER BY {column} {direction}"
```

The interpolated pieces in that example are application-owned constants, not raw request text.

## Authorized review workflow

1. Confirm scope, test accounts, and whether production testing is allowed.
2. Map inputs that reach search, login, reporting, or admin queries.
3. Review source or data-access code for string-built SQL.
4. Check whether the application uses bound parameters for values.
5. Check whether identifiers and sort clauses use an allow-list.
6. In a test environment, exercise the feature with ordinary and unexpected input and record errors, status codes, and result differences.
7. Confirm the database account privileges and whether errors leak query details.
8. Report the affected entry point, evidence, impact, and the safe query change.

Prefer code review when source is available. Dynamic testing without source can still show symptoms, but a missing error message does not prove the query is safe.

Keep request volume low. Do not use destructive statements, dump unrelated tables, or access other customers' data unless the rules of engagement explicitly allow that proof.

## Code review checks

Look for these patterns:

- SQL assembled with `+`, format strings, interpolation, or `StringBuilder`
- ORM raw-query helpers that accept concatenated text
- Stored procedures called with dynamically built SQL inside the procedure
- Allow-lists that can be bypassed by unexpected case, encoding, or extra tokens
- Client-side validation with no matching server-side check
- Database errors returned to the browser
- One shared database account with write or admin rights for every feature

Ask these questions for each query:

- Is every value bound through the driver or ORM?
- Are table names, column names, and sort directions chosen from a fixed list?
- Does the query return only the fields the caller needs?
- Does the database account have only the rights that feature requires?

A parameterized query can still be an authorization bug. Binding prevents the value from changing SQL syntax. It does not decide whether the current user may read the matching row.

## Application testing checks

During an authorized test, record behavior rather than trying to extract data:

- Does the feature accept unexpected characters, types, or lengths?
- Do error pages reveal SQL text, table names, or driver messages?
- Do two similar requests return different result counts, timings, or status codes without a business reason?
- Does a search, sort, or identifier field change more than the intended record?
- Are the same checks present on the API and the HTML form?
- Does a stored value later appear in an admin search or export query?

Use a staging copy when possible. If you must test production, coordinate timing, avoid load spikes, and stop if the application becomes unstable.

Automated scanners can highlight candidate entry points. Treat their output as a lead, then confirm the query construction and the actual impact.

## Database hardening

Application fixes come first. Database controls limit damage if a query bug remains.

| Control | Purpose |
|---------|---------|
| Least-privilege accounts | The app cannot read or write unrelated objects |
| Separate read and write users | A reporting bug cannot modify data |
| No admin rights for the app | Schema changes and file features stay unavailable |
| Parameterized data-access layer | New features inherit the safe pattern |
| Stored procedures with bound arguments | Callers cannot rewrite the procedure body |
| Disabled unused features | File, network, or OS extensions stay off |
| Encrypted connections | Query traffic is protected in transit |

Do not rely on hiding error messages as the only control. Quiet failures make diagnosis harder, but the query can still be injectable.

## Detection and logging

Useful signals include:

- Database errors that mention syntax, quotes, or unexpected tokens
- A sudden rise in failed queries from one account or client
- Application logs that show raw SQL containing request data
- WAF or API-gateway alerts for query-like input
- Queries that return far more rows than the feature normally returns
- Access to tables the feature does not normally use

Log the request identifier, account, endpoint, and database error class. Avoid writing secrets, session tokens, or full sensitive result sets into logs.

Detection is a backstop. A quiet application can still be vulnerable.

## Prevention checklist

- Use parameterized queries or a safe ORM API for every value
- Allow-list identifiers and sort clauses
- Validate type, length, and format on the server
- Return generic errors to users and detailed errors to protected logs
- Give each application feature a least-privilege database account
- Review stored data before it is reused in a later query
- Add tests that fail if a query starts concatenating input
- Recheck third-party plugins and report builders that emit SQL
- Keep the ORM, driver, and database engine updated

Input validation helps, but it is not a substitute for parameterization. A value can be valid for the business field and still be unsafe if it is pasted into SQL.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Escaping quotes by hand | Bind values through the database API |
| Trusting client-side validation | Enforce checks and parameterization on the server |
| Parameterizing values but concatenating column names | Map identifiers through an allow-list |
| Assuming an ORM is always safe | Review raw-query and string-built ORM calls |
| Treating a WAF as the fix | Repair query construction |
| Using one database admin account | Grant only the rights each feature needs |
| Ignoring stored values | Review later queries that reuse saved data |
| Proving impact by dumping production tables | Use a test dataset and the agreed evidence standard |

## Resources

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide)
- [SQLite Pocket Reference](./sqlite.md)
- [Web Testing Techniques](../web-testing/techniques.md)
