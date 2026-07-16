# SeaCMS 13.6 dmplayer `vid` Reflected Cross-Site Scripting

## Submission Fields

- Vendor: SeaCMS
- Product: SeaCMS
- Affected version: 13.6, verified. Older versions using the same dmplayer template may also be affected.
- Component: `js/player/dmplayer/player/index.php`
- Vulnerability class: Reflected Cross-Site Scripting
- CWE: CWE-79
- Suggested CVSS v3.1: 6.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- Authentication required: No
- User interaction: Required
- Remote attack vector: Yes

## Description

SeaCMS 13.6 contains a reflected cross-site scripting vulnerability in the front-end dmplayer page. The `vid` query parameter is written directly into a JavaScript string without JavaScript escaping or HTML encoding.

An unauthenticated attacker can craft a URL that executes arbitrary JavaScript in the victim browser. If the victim is an authenticated administrator, this can be used as a browser-side pivot into same-origin administrative actions. The verified primitive is reflected XSS; any administrative code-execution chain requires administrator interaction and should be treated as a chained impact, not as unauthenticated RCE.

## Root Cause

`seacms/js/player/dmplayer/player/index.php:190`:

```php
var zurl="<?php echo ($_GET['vid']); ?>";
```

The value is not encoded for a JavaScript string context.

## Proof of Concept

Use an authorized test instance:

```http
GET /js/player/dmplayer/player/index.php?vid=%22%3Bdocument.documentElement.setAttribute(%22data-c001%22%2C%22ok%22)%3B%2F%2F&url=http://example.com/a.m3u8,1&color=fff HTTP/1.1
Host: <target>
```

## Observed Result

The response executes the injected JavaScript. In browser validation, `document.documentElement.getAttribute("data-c001")` returned `ok`.

## Expected Result

User-controlled query parameters must not be executable as JavaScript.

## Remediation

- Encode `vid` with a JavaScript-string-safe encoder such as `json_encode($value, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP)`.
- Validate `vid` against the expected player identifier format before use.
- Apply a restrictive Content Security Policy to reduce XSS impact.