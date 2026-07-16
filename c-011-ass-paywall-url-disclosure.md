# SeaCMS 13.6 `ass.php` Unauthenticated VIP/Paywalled Playback URL Disclosure

## Submission Fields

- Vendor: SeaCMS
- Product: SeaCMS
- Affected version: 13.6, verified
- Component: `ass.php`
- Vulnerability class: Missing Authorization / Sensitive Information Disclosure
- CWE: CWE-862, CWE-200
- Suggested CVSS v3.1: 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- Authentication required: No
- User interaction: None
- Remote attack vector: Yes

## Description

SeaCMS 13.6 exposes playback metadata through `ass.php` without enforcing the same payment or VIP authorization that is represented in the returned metadata. The endpoint returns the complete playback URL list even when `isauth` indicates the caller is not authorized.

An unauthenticated attacker can retrieve paywalled or VIP media URLs directly from the endpoint.

## Root Cause

`seacms/ass.php` reads play data and payment/VIP metadata:

- `sea_playdata` is queried for playback body data.
- `sea_data.v_money`, `v_vip`, and `v_try` are read.
- `isauth` is calculated.

The endpoint still returns the full `video` URL array before enforcing authorization.

Relevant locations:

- `seacms/ass.php:95` queries `sea_playdata`.
- `seacms/ass.php:113` reads `v_money`.
- `seacms/ass.php:128` calculates `isauth`.
- `seacms/ass.php:173` returns `video`, `try`, `jifen`, and `isauth`.

## Proof of Concept

For a video configured as paywalled/VIP:

```http
GET /ass.php?cb=cb&vid=2&vfrom=0&vpart=0 HTTP/1.1
Host: <target>
```

## Observed Result

The unauthenticated response included full escaped playback URLs, for example:

```json
"http:\/\/127.0.0.1\/private\/c011_secret_1.m3u8"
```

The same response also contained:

```json
"jifen":"123","try":"60","isauth":"n"
```

This shows the endpoint disclosed the media URLs even while marking the caller unauthorized.

## Expected Result

If the caller is not authorized, the endpoint must not return the protected media URLs.

## Remediation

- Enforce authorization before assembling or returning playback URLs.
- For unauthorized users, return only public metadata and a purchase/login requirement.
- Keep server-side playback URL generation behind the same access-control decision used by the video page.