# SeaCMS 13.6 dmku Unauthenticated Management Actions and Conditional SQL Injection

## Submission Fields

- Vendor: SeaCMS
- Product: SeaCMS
- Affected version: 13.6, verified when the dmku bullet-comment module is enabled
- Component: `js/player/dmplayer/dmku/index.php`, `js/player/dmplayer/dmku/class/mysqli.class.php`
- Vulnerability class: Missing Authorization; SQL Injection
- CWE: CWE-862, CWE-89
- Suggested CVSS v3.1: 6.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L`
- Authentication required: No
- User interaction: None
- Remote attack vector: Yes
- Default exposure note: The remote default configuration had the module disabled. The vulnerability is reachable after `danmuon` is enabled.

## Description

SeaCMS 13.6 dmku exposes bullet-comment list and management actions through a front-end endpoint. When the dmku module is enabled, unauthenticated users can list and delete bullet-comment records. The same endpoint also interpolates the `limit` request parameter into SQL without numeric validation, creating a SQL injection point in the `LIMIT` clause.

The authorized remote test verified unauthenticated list and delete actions. It also verified that the `limit` value is parsed as SQL syntax: `limit=1 -- ` was accepted, while malformed suffixes such as `limit=1 xyz` caused a server-side SQL failure.

## Root Cause

The module gate is only a feature flag:

```php
if($yzm['danmuon']!='on'){echo '弹幕系统已关闭！';die;}
```

No administrative authentication is required for management actions:

```php
else if ($_GET['ac'] == "del") { ... }
```

The SQL injection point is in `seacms/js/player/dmplayer/dmku/class/mysqli.class.php:281` and `:309`:

```php
SELECT * FROM sea_danmaku_list ORDER BY time DESC limit $index,$limit
SELECT * FROM sea_danmaku_report ORDER BY time DESC limit $index,$limit
```

The unauthenticated delete sink is in the same file:

```php
DELETE FROM sea_danmaku_list WHERE cid={$id}
```

## Proof of Concept

List bullet comments without authentication:

```http
GET /js/player/dmplayer/dmku/index.php?ac=list&page=1&limit=1 HTTP/1.1
Host: <target>
```

SQL syntax probe:

```http
GET /js/player/dmplayer/dmku/index.php?ac=list&page=1&limit=1%20--%20 HTTP/1.1
Host: <target>
```

Unauthenticated delete:

```http
GET /js/player/dmplayer/dmku/index.php?ac=del&id=<cid>&type=list HTTP/1.1
Host: <target>
```

## Observed Result

With dmku temporarily enabled on the authorized test instance:

- `ac=list&page=1&limit=1` returned the test bullet-comment record.
- `limit=1 -- ` returned the same record, proving SQL syntax was accepted in the `limit` parameter.
- `limit=1 xyz` and `limit=1+0` produced server-side failures.
- `ac=del&id=<cid>&type=list` deleted the record without authentication.

## Expected Result

Only authenticated administrators should be able to list administrative dmku data or delete records. Pagination values should be strictly numeric.

## Remediation

- Require an authenticated administrator session or a strong management token for `list`, `reportlist`, `del`, and `edit`.
- Cast `page` and `limit` to integers and enforce a safe maximum.
- Use parameterized queries and avoid interpolating pagination values directly into SQL.
- Keep the module disabled until authorization and SQL handling are fixed.