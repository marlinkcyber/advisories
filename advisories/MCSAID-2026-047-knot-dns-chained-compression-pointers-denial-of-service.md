# Knot DNS: Unbounded Chained Compression Pointer Traversal leads to CPU Exhaustion and Denial of Service

- **Advisory ID:** MCSAID-2026-047
- **CVE ID:** [CVE-2026-156850](https://www.cve.org/CVERecord?id=CVE-2026-156850)
- **Published:** 2026-12-22
- **Severity:** High (CVSS 7.5 – CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)
- **CVSS 4.0:** 8.7 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N)
- **Vulnerability type:** Inefficient algorithmic complexity in DNS message parsing, CPU exhaustion, Denial of Service (DoS)
- **Current state:** Fix released by vendor in Knot DNS 3.5.10 and 3.6.2
- **Exploitation:** Easy (unauthenticated, remote, single UDP datagrams), not seen in the wild
- **Software:** [Knot DNS](https://github.com/CZ-NIC/knot)
- **CWE:** [CWE-407: Inefficient Algorithmic Complexity](https://cwe.mitre.org/data/definitions/407.html)
- **Discovered by:** Vlatko Kosturjak of Marlink Cyber

---

## Summary

Knot DNS validates every domain name of an incoming DNS message with `knot_dname_wire_check()` from `libknot`. The function follows DNS compression pointers for as long as each pointer refers to an earlier offset of the message. It does not limit how many pointers are followed, neither per name nor per message.

A message can therefore contain a long chain of compression pointers, each pointing to the previous one, and many resource records whose names refer to the end of that chain. The parser walks the whole chain again for every such name, so the work grows with the product of the number of pointers and the number of names, which is quadratic in the message size.

An unauthenticated remote attacker can send such messages to an authoritative server to keep the `knotd` query-processing workers busy and deny service. According to the CVE record, single UDP datagrams with thousands of backward pointers referenced by thousands of records are sufficient.

The issue is fixed in Knot DNS 3.5.10 and 3.6.2, which limit the total number of compression pointers followed while parsing one message.

---

## Affected Versions

| Version | Status |
|---------|--------|
| Knot DNS before 3.5.10 | Vulnerable |
| Knot DNS 3.6.0 and 3.6.1 | Vulnerable |
| Knot DNS 3.5.10 | Fixed |
| Knot DNS 3.6.2 | Fixed |

The version ranges are those of the CVE record. The vulnerable code is present in the 3.5.9, 3.6.0 and 3.6.1 sources, and the fix is present in the 3.5.10 and 3.6.2 sources.

---

## Impact

An attacker who can send DNS messages to a vulnerable server can make it spend a disproportionate amount of CPU time on parsing a single message. By sending a modest stream of such messages, the attacker can keep the query-processing workers of `knotd` occupied, so that legitimate queries are delayed or dropped. The result is a denial of service of the authoritative DNS server.

No authentication is needed, and the message is parsed in full before the query is evaluated. Because the attack works with single UDP datagrams, the attacker does not need to receive any response, so the source address can be spoofed.

The fault is purely computational. No memory corruption or information disclosure is expected from this issue.

---

## Exploitation

The attacker needs to be able to deliver DNS messages to the server, which for a public authoritative server means anyone on the Internet. The crafted message contains:

- a region with a long chain of compression pointers, where each pointer refers to the pointer before it, and
- many resource records whose names point to the end of that chain.

Each compression pointer is two bytes long and each record is only slightly longer, so a single message of at most 64 KiB holds thousands of both. The cost is paid when the message is parsed, regardless of whether the query is later answered or refused.

We are not aware of exploitation in the wild.

---

## Details

### Affected code

Links below refer to the Knot DNS 3.6.0 sources (tag `v3.6.0`):

- [`src/libknot/dname.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/dname.c#L65-L129): `knot_dname_wire_check()`.
- [`src/libknot/packet/rrset-wire.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/packet/rrset-wire.c#L517-L537): `parse_header()`, which checks and unpacks the owner name of every record.
- [`src/libknot/packet/rrset-wire.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/packet/rrset-wire.c#L568-L595): `decompress_rdata_dname()`, which does the same for domain names inside RDATA.
- [`src/libknot/packet/wire.h`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/packet/wire.h#L1018-L1038): `knot_wire_seek_label()` and `knot_wire_next_label()`, used by `knot_dname_unpack()`.
- [`src/libknot/packet/pkt.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/packet/pkt.c#L712-L758): `parse_payload()`.
- [`src/knot/server/handler.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/handler.c#L15-L33): `handle_query()`, which parses every received query with `knot_pkt_parse()`.

### Root cause

`knot_dname_wire_check()` walks a name label by label. When it meets a compression pointer, it only verifies that the pointer refers to an earlier offset and then continues from there:

```c
	while (*name != '\0') {
		/* Check bounds (must have at least 2 octets remaining). */
		if (name + 2 > endp) {
			return KNOT_EMALF;
		}

		if (knot_wire_is_pointer(name)) {
			/* Check that the pointer points backwards
			 * otherwise it could result in infinite loop
			 */
			if (pkt == NULL) {
				return KNOT_EINVAL;
			}
			uint16_t ptr = knot_wire_get_pointer(name);
			if (ptr >= (name - pkt)) {
				return KNOT_EMALF;
			}

			name = pkt + ptr; /* Hop to compressed label */
			if (!is_compressed) { /* Measure compressed size only */
				wire_len += sizeof(uint16_t);
				is_compressed = true;
			}
		} else {
```

The "points backwards" check guarantees that the loop terminates, but it does not bound the amount of work. A chain of `k` pointers, each referring to the previous one, is valid and costs `k` iterations. The other limit in the function, the maximum name length of 255 octets (`KNOT_DNAME_MAXLEN`), is only accounted for real labels. A pointer hop adds nothing to `name_len`, so the length limit does not restrict the number of hops either.

The chain is walked once for every name that refers to it. `parse_header()` runs the check for the owner name of each record and then unpacks the name, which follows the same pointers a second time through `knot_wire_seek_label()`:

```c
	int compr_size = knot_dname_wire_check(src.position, wire + pkt_size, wire);
	if (compr_size <= 0) {
		return KNOT_EMALF;
	}

	knot_dname_storage_t buff;
	int decompr_size = knot_dname_unpack(buff, src.position, sizeof(buff), wire);
```

`decompress_rdata_dname()` repeats the same two steps for domain names inside RDATA.

`parse_payload()` parses the answer, authority and additional sections of every message, and accepts as many records as fit into it (`pkt->size / KNOT_WIRE_RR_MIN_SIZE`). No state is shared between the names, so nothing remembers that the chain has already been traversed. The total work for one message is proportional to the number of chained pointers multiplied by the number of names that refer to the chain. Both factors grow linearly with the message size, so the parsing cost is quadratic.

As a rough upper bound derived from these limits (an estimate, not a measurement): a message of `S` bytes that spends half of its size on two-byte pointers and the other half on minimal 12-byte records has about `S/4` pointers and `S/24` records, which gives about `S²/96` pointer hops per pass. For a message close to the 64 KiB maximum that is in the order of tens of millions of hops for a single message, and each name is walked twice.

In `knotd`, `handle_query()` calls `knot_pkt_parse()` on every received message before the query is processed, for all transports. The flaw is located in `libknot`, so other programs that use the library to parse untrusted DNS messages run the same code. This advisory covers the authoritative server `knotd`.

---

## Indicators

The following indicators are derived from the source code analysis above:

- Unusually large inbound DNS messages (tens of kilobytes) that carry many records in the answer, authority or additional section. Ordinary queries are a few hundred bytes at most.
- UDP or TCP worker threads of `knotd` running at full CPU while the number of answered queries drops.

---

## Mitigations

The fix adds a decompression context with a pointer budget. `knot_dname_wire_check()` decrements the budget for every pointer it follows and rejects the message when the budget is used up:

```diff
--- a/src/libknot/dname.c
+++ b/src/libknot/dname.c
@@ -83,19 +83,26 @@ int knot_dname_wire_check(const uint8_t *name, const uint8_t *endp,
 			/* Check that the pointer points backwards
 			 * otherwise it could result in infinite loop
 			 */
-			if (pkt == NULL) {
+			if (decompr == NULL || decompr->pkt == NULL) {
 				return KNOT_EINVAL;
 			}
 			uint16_t ptr = knot_wire_get_pointer(name);
-			if (ptr >= (name - pkt)) {
+			if (ptr >= (name - decompr->pkt)) {
 				return KNOT_EMALF;
 			}
 
-			name = pkt + ptr; /* Hop to compressed label */
+			name = decompr->pkt + ptr; /* Hop to compressed label */
 			if (!is_compressed) { /* Measure compressed size only */
 				wire_len += sizeof(uint16_t);
 				is_compressed = true;
 			}
+
+			if (decompr != NULL) {
+				if (decompr->poi_budget <= 0) {
+					return KNOT_EMALF;
+				}
+				decompr->poi_budget--;
+			}
 		} else {
 			/* Check label length. */
 			if (*name > KNOT_DNAME_MAXLABELLEN) {
```

`parse_payload()` creates one context per message and passes it down to every name check, so the budget is shared by all names of the message. It is initialised to the message size:

```diff
--- a/src/libknot/packet/pkt.c
+++ b/src/libknot/packet/pkt.c
@@ -715,6 +715,11 @@ static int parse_payload(knot_pkt_t *pkt, unsigned flags)
 	assert(pkt->wire);
 	assert(pkt->size > 0);
 
+	knot_decompr_t decompr = {
+		.pkt = pkt->wire,
+		.poi_budget = pkt->size,
+	};
+
 	/* Reserve memory in advance to avoid resizing. */
 	size_t rr_count = knot_wire_get_ancount(pkt->wire) +
 	                  knot_wire_get_nscount(pkt->wire) +
```

With the fix, the number of pointers followed while parsing a message is at most the size of the message in bytes, which makes the cost linear.

The 3.5.10 and 3.6.2 release notes list the fix as: "libknot: uncontrolled compression-pointer traversal in DNS message parsing".

- Upstream fix (3.6 branch): [`45cb14a02253`](https://github.com/CZ-NIC/knot/commit/45cb14a022536c8b029f398dff8516e34d5a5435) – libknot/pkt parsing: limit work on chained compression pointers
- Upstream fix (3.5 branch): [`47cdfb909737`](https://github.com/CZ-NIC/knot/commit/47cdfb909737ff695c474113af0f85cf675aef45)
- Upstream fix (development branch): [`77d84dcd28c9`](https://github.com/CZ-NIC/knot/commit/77d84dcd28c9ae02ca7c255be9c2c776d166c6e3)
- Released in [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html) and [Knot DNS 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS) (2026-10-21)

---

## Recommendations

- Upgrade to Knot DNS 3.5.10, 3.6.2 or later, or backport the upstream fix listed above.
- Other software that links `libknot` should be rebuilt against a fixed library version. The fix changes the signatures of `knot_dname_wire_check()` and `knot_rrset_rr_from_wire()`.
- Until the upgrade is done, consider dropping oversized inbound DNS queries at the network edge where this is compatible with the deployment. Ordinary queries are small, and a size limit reduces the quadratic factor. This lowers the impact but does not remove the flaw.
- Monitor the CPU usage of the `knotd` worker threads and the size distribution of inbound queries.

---

## Timeline

- 2026-07-27 – Fix authored upstream (author date of the fix commits)
- 2026-10-17 – Fix committed to the 3.5 and 3.6 release branches
- 2026-10-21 – Knot DNS 3.5.10 and 3.6.2 released with the fix
- 2026-12-21 – CVE-2026-156850 published (CNA: VulnCheck)
- 2026-12-22 – Public advisory released

---

## References

- Upstream fix: [libknot/pkt parsing: limit work on chained compression pointers (3.6)](https://github.com/CZ-NIC/knot/commit/45cb14a022536c8b029f398dff8516e34d5a5435), [3.5](https://github.com/CZ-NIC/knot/commit/47cdfb909737ff695c474113af0f85cf675aef45), [development branch](https://github.com/CZ-NIC/knot/commit/77d84dcd28c9ae02ca7c255be9c2c776d166c6e3)
- Release notes: [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html), [NEWS for 3.6.2](https://github.com/CZ-NIC/knot/blob/v3.6.2/NEWS), [NEWS for 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS)
- Vulnerable code: [`knot_dname_wire_check()` in Knot DNS 3.6.0](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/dname.c#L65-L99), [`parse_header()` in Knot DNS 3.6.0](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/packet/rrset-wire.c#L526-L537)
- CVE record: [CVE-2026-156850](https://www.cve.org/CVERecord?id=CVE-2026-156850)
- VulnCheck advisory: [Knot DNS before 3.5.10 and 3.6.2 DoS via Chained Compression Pointers](https://www.vulncheck.com/advisories/knot-dns-before-3.5.10-and-3.6.2-dos-via-chained-compression-pointers)
- Marlink Cyber Security Advisory: [MCSAID-2026-047](https://github.com/marlinkcyber/advisories/blob/main/advisories/MCSAID-2026-047-knot-dns-chained-compression-pointers-denial-of-service.md)
- Software: [Knot DNS](https://github.com/CZ-NIC/knot)
