# Indicator Definition: N (draft v1, for approval)

Status: DRAFT. Not frozen. Becomes binding only after approval, hashing, and entry in the decision log (proposed D-027).

## 0. Frozen inputs and existing behaviour

- Raw `hosts` records in the per-APK manifest JSON files (`raw_files_manifest.csv`, freeze 2026-10-30 12:09:59 UTC). Each record holds a host, the caller package whose code contains the string, and an IP-literal flag.
- Extraction (`extract_v2.py`, frozen): every `const-string` instruction in DEX code is scanned for URLs with scheme `http`, `https`, `ws` or `wss`. The hostname is lower-cased and a trailing dot removed. It is kept if it is an IP literal or matches a syntactic hostname pattern whose last label is 2 to 63 letters. URLs that cannot be parsed are counted in `n_urls_unparseable` and dropped.
- Frozen denylist (`config_v2.py`, `HOST_DENYLIST`, 14 entries, frozen 2026-10-24 in `catalog_freeze.json`): schemas.android.com, www.w3.org, ns.adobe.com, xmlpull.org, www.xmlpull.org, xml.apache.org, schemas.xmlsoap.org, purl.org, json-schema.org, example.com, example.org, example.net, schemas.microsoft.com, schemas.openxmlformats.org. A host is denied if it equals an entry or ends with "." plus an entry.

No decision-log entry before this one specifies how the per-app value of N is computed. The per-app counts in `apk_level.csv` (`hosts_distinct_all`, `hosts_distinct_sdk`, `hosts_distinct_first_party`) were produced by the frozen aggregation, but no analysis of them has been carried out. This entry fixes the definition before any analysis.

## 1. Host acceptance rules

A host record counts towards N only if all of the following hold, applied in order.

1. **Frozen denylist.** `host_denied(host)` is false.
2. **Extension denylist.** The host does not equal, and does not end with "." plus, any entry in `n_host_extension_denylist_v1.csv` (13 entries; SHA-256 97e64ec8976f2def78eb549eae9f340a577f795f651e61ad876f9caffb4ebd92). Every entry was chosen before any host data was inspected, from one of four a priori categories: XML or RDF namespace identifiers, XML parser feature identifiers, licence text URLs, and platform documentation links. These strings identify standards or documents and are not network endpoints.
3. **Registered top-level domain.** For hostnames, the last label must be an ICANN top-level domain in the Public Suffix List at commit 9dfbe81931367b3f0af21035c36ae7eeb830dd88 (file SHA-256 d3e6243b51695327984abb3e2a5aa7077096867f75121e031e6a5a3840ca8bcd; 1,447 ICANN TLDs). This removes strings that only look like hostnames, such as Java identifiers in URL form (for example `javax.xml.xmlconstants`), and reserved names such as `.test`, `.invalid`, `.localhost`, `.example` and `.local`.
4. **Globally routable IP literals.** IP literals count only if Python's `ipaddress` module reports them as global. Loopback, private, link-local, unspecified, multicast and reserved addresses are excluded.

## 2. Definition

- N (primary) = number of distinct accepted hosts whose caller package is attributed to `sdk` by the frozen classifier.
- N_all (descriptive) = number of distinct accepted hosts from any caller.

Hosts are compared after lower-casing and trailing-dot removal. Subdomains are distinct hosts in the primary definition.

## 3. Sensitivity variants

- N_frozen: rules 1, 3 and 4 only, without the extension denylist. This shows the effect of the extension.
- N_reg: accepted hosts collapsed to their registrable domain (public suffix plus one label) using the same pinned Public Suffix List, so a provider's many subdomains count once.
- N_audited: after the primary computation, the 100 hosts that occur in the most apps (counted by number of apps only; no association with any other variable is computed) are classified by a single rule: a host is added to an audit denylist if it is an XML or RDF namespace identifier, a parser feature identifier, a licence or documentation page, or a reserved or test domain. Each classification is recorded with its reason. N_audited applies the audit denylist on top of the primary rules. The primary definition is not changed by the audit.

## 4. Known measurement limits

- A hard-coded URL is a reference, not evidence that the host is contacted at run time. N measures embedded endpoint references.
- Hosts assembled at run time (string concatenation, configuration downloaded from a server) are invisible.
- Only DEX `const-string` values are scanned. Hosts in resources, native libraries and cross-platform bundles (Flutter, React Native, Unity) are not seen (see D-008); N is a lower bound for framework apps.
- URLs without a scheme (bare hostnames) are not captured.
- Hostnames in internationalised (punycode) form are not captured, because the frozen extraction pattern accepts only letters in the last label.
- The extension denylist is deliberately narrow. Hosts that serve both as identifiers and as endpoints were not added, so some non-endpoint references remain. N_audited measures how much this matters.

## 5. Sources

1. Public Suffix List, https://github.com/publicsuffix/list (commit 9dfbe81931367b3f0af21035c36ae7eeb830dd88), maintained by the Mozilla Foundation.
2. Python Software Foundation, `ipaddress` module documentation, https://docs.python.org/3/library/ipaddress.html (definition of global addresses based on the IANA special-purpose address registries).
3. D. Eastlake and A. Panitz, "Reserved Top Level DNS Names," RFC 2606, IETF, 1999, doi:10.17487/RFC2606.
4. S. Cheshire and M. Krochmal, "Special-Use Domain Names," RFC 6761, IETF, 2013, doi:10.17487/RFC6761.
