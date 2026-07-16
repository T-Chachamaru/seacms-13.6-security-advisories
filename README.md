# SeaCMS 13.6 Security Advisories

This repository contains public, sanitized vulnerability advisories for SeaCMS 13.6. Each advisory is written as a standalone report suitable for vulnerability database submissions such as VulDB and CVE request references.

## Advisories

- [C-001: dmplayer `vid` reflected XSS](c-001-dmplayer-reflected-xss.md)
- [C-002A: member `oldpic` stored XSS](c-002a-member-oldpic-stored-xss.md)
- [C-002B: member `oldpic` conditional arbitrary file deletion](c-002b-member-oldpic-file-deletion.md)
- [C-004: `zyapi.php` `ids` SQL injection](c-004-zyapi-ids-sql-injection.md)
- [C-007: `err.php` `errtxt` reflected XSS](c-007-errtxt-reflected-xss.md)
- [C-008: member `del_pl` path traversal file deletion](c-008-member-del-pl-js-file-deletion.md)
- [C-009: search cascade template condition injection RCE](c-009-search-cascade-template-rce.md)
- [C-011: `ass.php` paywalled playback URL disclosure](c-011-ass-paywall-url-disclosure.md)
- [D-001: optional Locoy collector default password to template RCE](d-001-locoy-default-password-template-rce.md)
- [D-002: dmku unauthenticated management actions and conditional SQL injection](d-002-dmku-unauth-management-sqli.md)
- [D-003: WeChat XML entity SQL injection](d-003-weixin-xml-entity-sqli.md)

## Notes

- Product: SeaCMS
- Verified version: 13.6
- All reports are sanitized and use generic target placeholders.
- Some advisories require optional modules or specific configuration to be enabled. Those conditions are stated in the affected advisory.

## License

The text in this repository is released under the MIT License.
