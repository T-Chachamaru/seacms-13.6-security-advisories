# SeaCMS 13.6 `zyapi.php` `ids` Parameter SQL Injection

## Submission Fields

- Vendor: SeaCMS
- Product: SeaCMS
- Affected version: 13.6, verified
- Component: `zyapi.php`
- Vulnerability class: SQL Injection
- CWE: CWE-89
- Suggested CVSS v3.1: 6.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- Authentication required: No
- User interaction: None
- Remote attack vector: Yes

## Description

SeaCMS 13.6 exposes a video API endpoint where the `ids` parameter is inserted into an SQL `IN (...)` clause after only `addslashes()`. The parameter is not parsed as a strict comma-separated integer list.

The remote validation showed that MySQL expressions are evaluated inside the `ids` parameter. This confirms SQL injection into the numeric expression context. The built-in SQL guard and the numeric `IN` context restrict common `UNION`, subquery, and file-write payloads, so the verified issue should be reported as a limited SQL injection / query manipulation primitive rather than full database takeover.

## Root Cause

`seacms/zyapi.php:31`:

```php
$ids = addslashes($_GET['ids']);
```

`seacms/zyapi.php:63`:

```php
$sql .= " AND d.v_id in (". $ids .")";
```

## Proof of Concept

Baseline:

```http
GET /zyapi.php?ac=videolist&ids=2 HTTP/1.1
Host: <target>
```

Expression injection:

```http
GET /zyapi.php?ac=videolist&ids=2%2b1 HTTP/1.1
Host: <target>
```

## Observed Result

- `ids=2` returned video id `2` with marker title `REMOTE_AUDIT_VOD`.
- `ids=2+1` returned video id `3` with marker title `REMOTE_AUDIT_OTHER`.

This proves the parameter is interpreted as SQL expression syntax instead of a validated integer list.

## Expected Result

`ids` should only accept integers separated by commas. SQL expressions should not be evaluated.

## Remediation

- Split `ids` by comma and cast each item with `intval()`.
- Reject empty or non-numeric items.
- Build the `IN` list from sanitized integer values only, or use parameterized queries.
- Keep SQL guard logic as defense-in-depth, not as the primary SQL injection protection.