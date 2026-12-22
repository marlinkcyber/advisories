# Knot DNS: QUIC Connections Never Evicted on the XDP Path leads to Connection Table Exhaustion and Denial of Service

- **Advisory ID:** MCSAID-2026-048
- **CVE ID:** [CVE-2026-156851](https://www.cve.org/CVERecord?id=CVE-2026-156851)
- **Published:** 2026-12-22
- **Severity:** High (CVSS 7.5 – CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)
- **CVSS 4.0:** 8.7 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N)
- **Vulnerability type:** Missing release of resource, connection table exhaustion, Denial of Service (DoS)
- **Current state:** Fix released by vendor in Knot DNS 3.5.10 and 3.6.2
- **Exploitation:** Easy (unauthenticated, remote) where DNS over QUIC is served through XDP, not seen in the wild
- **Software:** [Knot DNS](https://github.com/CZ-NIC/knot)
- **CWE:** [CWE-772: Missing Release of Resource after Effective Lifetime](https://cwe.mitre.org/data/definitions/772.html)
- **Discovered by:** Vlatko Kosturjak of Marlink Cyber

---

## Summary

Knot DNS keeps the state of DNS-over-QUIC connections in a per-worker connection table. The periodic maintenance routine `knot_quic_table_sweep()` is responsible for closing connections when the table is over its limits and for removing connections that have timed out.

Since Knot DNS 3.5.6, the sweep closes an over-limit connection by sending a QUIC CONNECTION_CLOSE packet, and the connection is removed from the table as part of sending that packet. The XDP listener calls the sweep without a reply context, because it has no path to send such a packet. In that case the sweep does nothing at all: the connection stays in the table and the routine returns.

An unauthenticated remote attacker can flood a DNS-over-QUIC XDP listener with QUIC Initial packets until the number of connections exceeds the limit. From that moment the sweep no longer evicts anything, including connections that have timed out, so the table stays exhausted after the flood has stopped.

The issue is fixed in Knot DNS 3.5.10 and 3.6.2.

---

## Affected Versions

| Version | Status |
|---------|--------|
| Knot DNS 3.5.5 and earlier | Not affected according to the CVE record |
| Knot DNS 3.5.6 through 3.5.9 | Vulnerable |
| Knot DNS 3.6.0 and 3.6.1 | Vulnerable |
| Knot DNS 3.5.10 | Fixed |
| Knot DNS 3.6.2 | Fixed |

Only servers that serve DNS over QUIC through the XDP listener are affected (the `quic` option of the `xdp` configuration section). DNS over QUIC on a regular UDP socket (`listen-quic`) uses a sweep with a working reply path and is not affected.

The version ranges are those of the CVE record. They match the source code: in 3.5.5 the sweep still removed over-limit connections itself, and that removal was dropped in 3.5.6. The vulnerable code is present in the 3.5.9, 3.6.0 and 3.6.1 sources, and the fix is present in the 3.5.10 and 3.6.2 sources.

---

## Impact

An attacker who can send UDP packets to the QUIC port of an XDP listener can push the QUIC connection table of the XDP workers over its configured limit (`quic-max-clients`) and keep it there:

- Connections created by the attacker are never evicted, neither for exceeding the limit nor for being idle.
- The memory held for each of them (QUIC and TLS session state) is not released, and every further Initial packet adds another entry.
- The state does not recover when the attack stops. The CVE record describes the result as permanent exhaustion of the connection table. It is cleared only by restarting the server.

The result is a denial of service of the DNS-over-QUIC service on the XDP listener. The resources that `knotd` holds for QUIC connections are no longer bounded by the configured limit.

---

## Exploitation

The attacker needs to reach the QUIC port of a server that has QUIC over XDP enabled. No authentication and no completed handshake are needed.

A connection entry is created when the first valid Initial packet of a new connection arrives. Vulnerable versions do not require a Retry round trip before allocating the entry (`quic_require_retry()` always returns `false`), so the source address is not validated at that point. The attacker only has to create connections faster than they expire, until their number exceeds the limit. After that the state sustains itself and no further traffic is required.

We are not aware of exploitation in the wild.

---

## Details

### Affected code

Links below refer to the Knot DNS 3.6.0 sources (tag `v3.6.0`):

- [`src/libknot/quic/quic_conn.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/quic_conn.c#L103-L154): `send_excessive_load()` and `knot_quic_table_sweep()`.
- [`src/knot/server/xdp-handler.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/xdp-handler.c#L382-L388): `xdp_handle_sweep()`, which calls the sweep without a reply context.
- [`src/knot/server/quic-handler.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/quic-handler.c#L199-L217): `quic_sweep_table()`, the sweep of the regular UDP path, for comparison.
- [`src/libknot/quic/quic.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/quic.c#L899-L911): the CONNECTION_CLOSE case of `knot_quic_send()`, which removes the connection from the table.
- [`src/libknot/quic/quic.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/quic.c#L637-L707): creation of a new connection in `knot_quic_handle()`.
- [`src/libknot/quic/quic_conn.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/quic_conn.c#L187-L215): `quic_table_add()`.

### Root cause

`knot_quic_table_sweep()` inspects the connection at the top of the expiry heap. If one of the table limits is exceeded, it asks for the connection to be closed with an "excessive load" error. Otherwise it handles timeouts:

```c
	while (!EMPTY_HEAP(table->expiry_heap)) {
		knot_quic_conn_t *c = *(knot_quic_conn_t **)HHEAD(table->expiry_heap);
		if ((c->flags & KNOT_QUIC_CONN_BLOCKED)) {
			break; // highly inprobable
		} else if (table->usage > table->max_conns) {
			knot_sweep_stats_incr(stats, KNOT_SWEEP_CTR_LIMIT_CONN);
			send_excessive_load(c, sweep_reply, table);
		} else if (ATOMIC_GET(table->obufs_size) > table->obufs_max) {
			knot_sweep_stats_incr(stats, KNOT_SWEEP_CTR_LIMIT_OBUF);
			send_excessive_load(c, sweep_reply, table);
		} else if (table->ibufs_size > table->ibufs_max) {
			knot_sweep_stats_incr(stats, KNOT_SWEEP_CTR_LIMIT_IBUF);
			send_excessive_load(c, sweep_reply, table);
		} else if (quic_conn_timeout(c, &now)) {
			int ret = knot_quic_handle_expiry(c);
			if (ret != NGTCP2_NO_ERROR) { // usually NGTCP2_ERR_IDLE_CLOSE or NGTCP2_ERR_HANDSHAKE_TIMEOUT
				knot_sweep_stats_incr(stats, KNOT_SWEEP_CTR_TIMEOUT);
				knot_quic_table_rem(c, table);
			} else {
				...
			}
		}
		knot_quic_cleanup(&c, 1);

		if (*(knot_quic_conn_t **)HHEAD(table->expiry_heap) == c) { // HHEAD already handled, NOOP, avoid infinite loop
			break;
		}
	}
```

The limit branches do not remove the connection themselves. They rely on `send_excessive_load()`:

```c
static void send_excessive_load(knot_quic_conn_t *conn, struct knot_quic_reply *reply,
                                knot_quic_table_t *table)
{
	if (reply != NULL) {
		reply->flags |= KNOT_QUIC_ERR_EXCESSIVE_LOAD;
		reply->handle_ret = KNOT_QUIC_HANDLE_RET_CLOSE;
		(void)knot_quic_send(table, conn, reply, 0, 0);
	}
}
```

With a reply context, `knot_quic_send()` writes the CONNECTION_CLOSE packet and calls `knot_quic_table_rem()`. This is what happens on the regular UDP path, where `quic_sweep_table()` passes a reply context. The XDP path passes `NULL`:

```c
void xdp_handle_sweep(xdp_handle_ctx_t *ctx)
{
#ifdef ENABLE_QUIC
	knot_quic_table_sweep(ctx->quic_table, NULL, &ctx->quic_closed);
```

With `reply == NULL`, `send_excessive_load()` is a no-op. The connection stays at the top of the heap, the final check of the loop sees the same connection again, and the sweep returns without having removed anything.

This has two consequences once `table->usage` is greater than `table->max_conns`:

1. The limit is never enforced, because no connection is evicted.
2. The timeout branch is never reached, because it is a later `else if` of the same chain. Connections whose idle or handshake timeout has expired therefore stay in the table as well.

From then on, a connection is removed only in reaction to a packet received for it, for example when its peer closes it or when a fatal error occurs. Connections that the attacker opened and abandoned never leave the table, which is why the condition persists after the flood.

Nothing prevents the table from going over the limit in the first place. `knot_quic_handle()` calls `quic_table_add()` for every acceptable Initial packet with an unknown connection ID, and neither function compares `table->usage` with `table->max_conns`. The limit is enforced only by the sweep.

The removal was part of the sweep until Knot DNS 3.5.5, where each limit branch called `knot_quic_table_rem(c, table)` directly after `send_excessive_load()`. Version 3.5.6 dropped these calls and left the removal to `knot_quic_send()`, which is not reached without a reply context.

---

## Indicators

The following indicators are derived from the source code analysis above:

- The sweep counts a connection as closed for the "count limit" reason even though nothing is removed. Affected servers can therefore be expected to log the notice `QUIC, terminated connections, count limit N` repeatedly (at most once every 10 seconds) while the number of connections does not decrease.
- Memory use of `knotd` that grows during a burst of QUIC Initial packets and does not return to its previous level afterwards.

---

## Mitigations

The fix removes the connection from the table directly when no reply context is available:

```diff
--- a/src/libknot/quic/quic_conn.c
+++ b/src/libknot/quic/quic_conn.c
@@ -107,6 +107,9 @@ static void send_excessive_load(knot_quic_conn_t *conn, struct knot_quic_reply *
 		reply->flags |= KNOT_QUIC_ERR_EXCESSIVE_LOAD;
 		reply->handle_ret = KNOT_QUIC_HANDLE_RET_CLOSE;
 		(void)knot_quic_send(table, conn, reply, 0, 0);
+	} else {
+		// in QUIC over XDP, we have no path to send the Close packet through
+		knot_quic_table_rem(conn, table);
 	}
 }
```

With the fix, the sweep on the XDP path evicts connections until the table is within its limits again, and the timeout branch becomes reachable afterwards.

The 3.5.10 and 3.6.2 release notes list the fix as: "libknot: connection table exhaustion during QUIC sweep".

- Upstream fix (3.6 branch): [`25451d0e63bd`](https://github.com/CZ-NIC/knot/commit/25451d0e63bd07a9a116c7a44fb08b84b84e1ac9) – libknot/QUICoverXDP: fix sweeping conns w/o possible Close reply
- Upstream fix (3.5 branch): [`b72153847bbb`](https://github.com/CZ-NIC/knot/commit/b72153847bbb926be955b70b04691740d3978bb3)
- Released in [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html) and [Knot DNS 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS) (2026-10-21)

---

## Recommendations

- Upgrade to Knot DNS 3.5.10, 3.6.2 or later, or backport the upstream fix listed above.
- Until the upgrade is done, disable QUIC on the XDP listener (the `quic` option of the `xdp` section). If DNS over QUIC is required, serve it through a regular socket with `listen-quic`, which is not affected.
- Restart `knotd` on servers that may already be in the exhausted state. The upgrade requires a restart anyway.
- Monitor the memory use of `knotd` and the QUIC sweep messages in the server log.

---

## Timeline

- 2026-10-15 – Fix authored upstream (author date of the fix commits)
- 2026-10-17 – Fix committed to the 3.5 and 3.6 release branches
- 2026-10-21 – Knot DNS 3.5.10 and 3.6.2 released with the fix
- 2026-12-21 – CVE-2026-156851 published (CNA: VulnCheck)
- 2026-12-22 – Public advisory released

---

## References

- Upstream fix: [libknot/QUICoverXDP: fix sweeping conns w/o possible Close reply (3.6)](https://github.com/CZ-NIC/knot/commit/25451d0e63bd07a9a116c7a44fb08b84b84e1ac9), [3.5](https://github.com/CZ-NIC/knot/commit/b72153847bbb926be955b70b04691740d3978bb3)
- Release notes: [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html), [NEWS for 3.6.2](https://github.com/CZ-NIC/knot/blob/v3.6.2/NEWS), [NEWS for 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS)
- Vulnerable code: [`knot_quic_table_sweep()` in Knot DNS 3.6.0](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/quic_conn.c#L103-L154), [`xdp_handle_sweep()` in Knot DNS 3.6.0](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/xdp-handler.c#L385)
- CVE record: [CVE-2026-156851](https://www.cve.org/CVERecord?id=CVE-2026-156851)
- VulnCheck advisory: [Knot DNS 3.5.6 before 3.5.10 and 3.6.0 before 3.6.2 QUIC XDP DoS](https://www.vulncheck.com/advisories/knot-dns-3.5.6-before-3.5.10-and-3.6.0-before-3.6.2-quic-xdp-dos)
- Marlink Cyber Security Advisory: [MCSAID-2026-048](https://github.com/marlinkcyber/advisories/blob/main/advisories/MCSAID-2026-048-knot-dns-quic-xdp-connection-table-exhaustion.md)
- Software: [Knot DNS](https://github.com/CZ-NIC/knot)
