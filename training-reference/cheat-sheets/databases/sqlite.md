# SQLite Pocket Reference

SQLite is a serverless SQL database stored in a single file. The `sqlite3` command-line shell is the official way to inspect and query those files. This sheet covers everyday CLI use, schema inspection, and common SQL. For injection defenses, see the [SQL Injection cheat sheet](./sql-injection.md).

> Open and change database files only when you own them or are authorized to inspect them. Work on a copy when the original is evidence or production data.

## Contents

- [Opening a database](#opening-a-database)
- [CLI commands](#cli-commands)
- [Inspecting schema](#inspecting-schema)
- [Creating tables](#creating-tables)
- [Querying data](#querying-data)
- [Changing data](#changing-data)
- [Joins and aggregation](#joins-and-aggregation)
- [Indexes and query plans](#indexes-and-query-plans)
- [Import, export, and backup](#import-export-and-backup)
- [Parameters and safe queries](#parameters-and-safe-queries)
- [Useful pragmas](#useful-pragmas)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Opening a database

```bash
sqlite3 app.db
sqlite3 :memory:
sqlite3 app.db "SELECT sqlite_version();"
sqlite3 -header -column app.db "SELECT name FROM sqlite_schema WHERE type='table';"
```

| Invocation | Result |
|------------|--------|
| `sqlite3 app.db` | Open or create a file database |
| `sqlite3` | Open a temporary in-memory database |
| `sqlite3 app.db "SQL"` | Run one statement and exit |
| `-readonly` | Open an existing file without writing |
| `-header -column` | Print column names in aligned columns |

SQL statements end with a semicolon. Dot-commands such as `.tables` do not.

```sql
.help
.quit
```

## CLI commands

| Command | Purpose |
|---------|---------|
| `.help` | List shell commands |
| `.databases` | Show attached databases and files |
| `.tables` | List tables |
| `.schema ?TABLE?` | Show `CREATE` statements |
| `.fullschema` | Show schema and statistics tables |
| `.indexes ?TABLE?` | List indexes |
| `.mode column` | Align output in columns |
| `.headers on` | Show column names |
| `.nullvalue NULL` | Print a marker for SQL `NULL` |
| `.output file.txt` | Send later output to a file |
| `.once file.txt` | Send only the next result to a file |
| `.read script.sql` | Run SQL from a file |
| `.echo on` | Echo commands as they run |
| `.bail on` | Stop a script after the first error |
| `.timer on` | Show statement timing |

```sql
.headers on
.mode column
.nullvalue NULL
.tables
```

## Inspecting schema

```sql
SELECT name, type, sql
FROM sqlite_schema
WHERE type IN ('table', 'index', 'view', 'trigger')
ORDER BY type, name;

PRAGMA table_info(users);
PRAGMA index_list(users);
PRAGMA foreign_key_list(users);
```

| Source | What it shows |
|--------|----------------|
| `sqlite_schema` | Object names and original `CREATE` SQL |
| `PRAGMA table_info` | Column names, types, nullability, and defaults |
| `PRAGMA index_list` | Indexes on a table |
| `.schema users` | Recreate statement for one table |

SQLite uses dynamic typing. A declared type such as `INTEGER` is an affinity, not a hard constraint, unless you enable stricter checks.

## Creating tables

```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    token TEXT NOT NULL UNIQUE,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

ALTER TABLE users ADD COLUMN last_login TEXT;
DROP TABLE sessions;
```

`INTEGER PRIMARY KEY` is an alias for the internal `rowid`. Foreign keys are parsed by default but not enforced unless you run `PRAGMA foreign_keys = ON;` on each connection.

## Querying data

```sql
SELECT id, username, email
FROM users
WHERE email IS NOT NULL
ORDER BY username
LIMIT 20 OFFSET 0;

SELECT *
FROM users
WHERE username LIKE 'al%'
  AND created_at >= '2026-01-01';

SELECT DISTINCT email
FROM users;
```

| Clause | Purpose |
|--------|---------|
| `WHERE` | Filter rows |
| `ORDER BY` | Sort results |
| `LIMIT` / `OFFSET` | Page through results |
| `LIKE` | Pattern match with `%` and `_` |
| `IN` | Match a list of values |
| `IS NULL` / `IS NOT NULL` | Test for missing values |

Use `IS NULL` rather than `= NULL`. In SQL, `NULL = NULL` is unknown.

## Changing data

```sql
INSERT INTO users (username, email)
VALUES ('alice', 'alice@example.com');

UPDATE users
SET last_login = CURRENT_TIMESTAMP
WHERE username = 'alice';

DELETE FROM users
WHERE id = 12;

BEGIN;
UPDATE users SET email = 'new@example.com' WHERE id = 1;
COMMIT;
-- ROLLBACK; if the change should be discarded
```

Wrap related writes in a transaction. SQLite locks the database for writers, so keep transactions short.

## Joins and aggregation

```sql
SELECT users.username, sessions.token
FROM users
JOIN sessions ON sessions.user_id = users.id
WHERE users.username = 'alice';

SELECT users.username, COUNT(sessions.id) AS session_count
FROM users
LEFT JOIN sessions ON sessions.user_id = users.id
GROUP BY users.id, users.username
HAVING COUNT(sessions.id) > 0
ORDER BY session_count DESC;
```

| Join | Result |
|------|--------|
| `JOIN` / `INNER JOIN` | Rows with matches on both sides |
| `LEFT JOIN` | All left rows, with `NULL` when the right side is missing |
| `CROSS JOIN` | Every combination of rows |

`WHERE` filters rows before grouping. `HAVING` filters groups after aggregation.

## Indexes and query plans

```sql
CREATE INDEX idx_users_email ON users(email);
CREATE UNIQUE INDEX idx_users_username ON users(username);
DROP INDEX idx_users_email;

EXPLAIN QUERY PLAN
SELECT * FROM users WHERE email = 'alice@example.com';
```

An index helps lookups and joins on the indexed columns. It also adds write cost. Use `EXPLAIN QUERY PLAN` to see whether a query scans a table or searches an index.

## Import, export, and backup

```sql
.mode csv
.headers on
.once users.csv
SELECT id, username, email FROM users;

.import --csv users.csv users_import

.dump
.output app.sql
.dump
.output stdout

.backup backup.db
```

```bash
sqlite3 app.db ".backup backup.db"
sqlite3 app.db ".dump" > app.sql
sqlite3 restored.db < app.sql
```

`.dump` writes SQL that can recreate schema and data. `.backup` copies a consistent database file. Prefer `.backup` for a live database that may still be in use.

If the destination table does not exist, `.import --csv` creates it using the first row as column names. If the table already exists, every row is imported as data; use `--skip 1` for a CSV with a header. Check `.import` help before loading untrusted files.

## Parameters and safe queries

Bind values instead of concatenating them into SQL.

```sql
.parameter init
.parameter set :username alice
SELECT id, email FROM users WHERE username = :username;
```

```python
import sqlite3

conn = sqlite3.connect("app.db")
row = conn.execute(
    "SELECT id, email FROM users WHERE username = ?",
    ("alice",),
).fetchone()
```

Placeholders can stand in for values. They cannot stand in for table names, column names, or `ASC` / `DESC`. Map those structural choices to a fixed allow-list in application code.

## Useful pragmas

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode;
PRAGMA integrity_check;
PRAGMA user_version;
PRAGMA user_version = 3;
PRAGMA table_list;
```

| Pragma | Purpose |
|--------|---------|
| `foreign_keys` | Enable foreign-key enforcement |
| `journal_mode` | Show or set rollback/WAL mode |
| `integrity_check` | Check database consistency |
| `user_version` | Store an application schema version |
| `table_list` | List tables and related metadata |

WAL mode (`PRAGMA journal_mode = WAL;`) can improve concurrency for readers and a writer. Use `.backup` for a consistent live database backup. For raw forensic collection, quiesce all database activity throughout the copy or take an atomic filesystem snapshot, preserving the main database and any present `-wal` and `-shm` files.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Editing the only copy of a database | Work on a copy, especially for evidence |
| Forgetting the SQL semicolon | End statements with `;` |
| Using `= NULL` | Use `IS NULL` |
| Assuming foreign keys are enforced | Run `PRAGMA foreign_keys = ON` |
| Concatenating untrusted values into SQL | Bind parameters |
| Copying live database files without a consistent snapshot | Use `.backup`, or capture the database and any present sidecar files in an atomic filesystem snapshot or while all database activity is paused throughout the copy |
| Treating declared types as strict | Check actual stored values, or use a `STRICT` table |

## Resources

- [SQLite documentation](https://www.sqlite.org/docs.html)
- [Command Line Shell For SQLite](https://www.sqlite.org/cli.html)
- [SQLite SQL syntax](https://www.sqlite.org/lang.html)
- [SQLite PRAGMA statements](https://www.sqlite.org/pragma.html)
- [Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [SQL Injection cheat sheet](./sql-injection.md)
