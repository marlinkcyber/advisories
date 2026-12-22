# Knot DNS: Busy Loop in DNS-over-TLS Send Path `knot_tls_send()` leads to Denial of Service

- **Advisory ID:** MCSAID-2026-049
- **CVE ID:** [CVE-2026-156852](https://www.cve.org/CVERecord?id=CVE-2026-156852)
- **Published:** 2026-12-22
- **Severity:** High (CVSS 7.5 – CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)
- **CVSS 4.0:** 8.7 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N)
- **Vulnerability type:** Busy loop on write backpressure, CPU exhaustion, Denial of Service (DoS)
- **Current state:** Fix released by vendor in Knot DNS 3.5.10 and 3.6.2
- **Exploitation:** Easy (unauthenticated, remote) where DNS over TLS is enabled, not seen in the wild
- **Software:** [Knot DNS](https://github.com/CZ-NIC/knot)
- **CWE:** [CWE-835: Loop with Unreachable Exit Condition ('Infinite Loop')](https://cwe.mitre.org/data/definitions/835.html)
- **Discovered by:** Vlatko Kosturjak of Marlink Cyber

---

## Summary

Knot DNS sends DNS-over-TLS (DoT) responses with `knot_tls_send()` from `libknot`. The function buffers the response in the TLS session and then flushes it in a loop that repeats until all buffered data has been written or a fatal error occurs.

The client socket is non-blocking. When the client does not read, the socket send buffer fills up and the flush returns the non-fatal error `GNUTLS_E_AGAIN`. The loop does not wait for the socket to become writable and does not enforce its I/O timeout, so it calls the flush again immediately and spins at full CPU for as long as the client keeps the connection open.

An unauthenticated remote attacker can complete a TLS handshake, pipeline queries with large responses and stop reading. Each such connection traps one TCP worker of `knotd`. Because the same workers serve plain TCP, a handful of connections denies both DNS over TLS and DNS over TCP.

The issue is fixed in Knot DNS 3.5.10 and 3.6.2.

---

## Affected Versions

| Version | Status |
|---------|--------|
| Knot DNS 3.3.x and earlier | Not affected according to the CVE record |
| Knot DNS 3.4.0 through 3.5.9 | Vulnerable |
| Knot DNS 3.6.0 and 3.6.1 | Vulnerable |
| Knot DNS 3.5.10 | Fixed |
| Knot DNS 3.6.2 | Fixed |

Only servers with DNS over TLS enabled (`listen-tls`) are affected.

The version ranges are those of the CVE record. DNS over TLS was introduced in Knot DNS 3.4.0, and the send loop is already present in that release (as `knot_tls_send_dns()`). The vulnerable code is present in the 3.5.9, 3.6.0 and 3.6.1 sources, and the fix is present in the 3.5.10 and 3.6.2 sources. The CVE record lists no fixed release for the 3.4 branch.

---

## Impact

An attacker who can open TLS connections to the DoT port of a vulnerable server can block its TCP workers one by one. A blocked worker:

- runs at 100% CPU inside `knot_tls_send()`,
- no longer serves any of its other connections, and
- no longer accepts new connections.

`knotd` has a fixed number of TCP workers (`tcp-workers`), and each of them serves both the plain TCP and the TLS listeners. One stalled connection per worker is therefore enough to deny DNS over TLS and DNS over TCP completely, including everything that depends on these transports, such as retries of truncated UDP responses and zone transfers.

The worker stays blocked for as long as the attacker keeps the connection open without reading. The I/O timeout and the idle timeout of the server do not end the condition (see below).

---

## Exploitation

The attacker needs to reach the DoT port of the server. No authentication is required. The steps described in the CVE record are:

1. Connect and complete the TLS handshake.
2. Pipeline queries that produce large responses.
3. Stop reading from the connection while keeping it open.

When the receive window of the attacker and the send buffer of the server are full, the next response cannot be written and the worker enters the busy loop. Repeating this once per TCP worker blocks all of them. The attack needs a real TCP connection, so the source address cannot be spoofed, but it needs very little bandwidth and only a few connections.

We are not aware of exploitation in the wild.

---

## Details

### Affected code

Links below refer to the Knot DNS 3.6.0 sources (tag `v3.6.0`):

- [`src/libknot/quic/tls.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/tls.c#L271-L314): `knot_tls_send()`, with the send loop at lines 298–311.
- [`src/libknot/quic/tls.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/tls.c#L188-L199): the `TIMEOUT_CTX_INIT` and `TIMEOUT_CTX_UPDATE` macros.
- [`src/knot/server/tcp-handler.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/tcp-handler.c#L158-L224): `tcp_handle()`, which calls `knot_tls_send()` from the TCP worker.
- [`src/knot/server/tcp-handler.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/knot/server/tcp-handler.c#L432-L447): the event loop of the TCP worker, including the sweep of inactive connections.
- [`src/contrib/net.c`](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/contrib/net.c#L383-L402): `net_accept()`, which makes accepted sockets non-blocking.

### Root cause

`knot_tls_send()` corks the TLS session, queues the two-byte length prefix and the response, and then flushes the buffered data:

```c
	int timeout = conn->ctx->io_timeout, *timeout_ptr = &timeout;
	gnutls_record_set_timeout(conn->session, timeout);

	// Send the buffered data.
	while (gnutls_record_check_corked(conn->session) > 0) {
		TIMEOUT_CTX_INIT
		int ret = gnutls_record_uncork(conn->session, 0);
		if (ret < 0 && gnutls_error_is_fatal(ret) != 0) {
			return ret == GNUTLS_E_TIMEDOUT ? KNOT_ETIMEOUT :
			                                  KNOT_NET_ESEND;
		}
		TIMEOUT_CTX_UPDATE
		gnutls_record_set_timeout(conn->session, timeout);
	}

	return size;
```

Client sockets are accepted with `SOCK_NONBLOCK`, and the TLS session uses the socket directly (`gnutls_transport_set_int()`). `gnutls_record_uncork()` is called without the `GNUTLS_RECORD_WAIT` flag. When the kernel send buffer is full, it therefore returns `GNUTLS_E_AGAIN` and leaves the data corked. `GNUTLS_E_AGAIN` is not a fatal error, so the `return` is skipped, `gnutls_record_check_corked()` still reports pending data, and the loop runs again at once.

Nothing in the loop waits or gives up:

- There is no `poll()` for writability between the attempts, in contrast to `knot_tls_handshake()` in the same file.
- The I/O timeout is tracked but not enforced. The loop condition does not test the remaining time. The value is only passed to `gnutls_record_set_timeout()`, which sets the timeout for receiving records and does not limit a blocked send.
- The remaining time does not even decrease. `TIMEOUT_CTX_UPDATE` subtracts the duration of one iteration in whole milliseconds:

```c
#define TIMEOUT_CTX_UPDATE \
	if (*timeout_ptr > 0) { \
		clock_gettime(CLOCK_MONOTONIC, &end); \
		int running_ms = time_diff_ms(&begin, &end); \
		*timeout_ptr = MAX(*timeout_ptr - running_ms, 0); \
	}
```

An iteration that fails immediately with `GNUTLS_E_AGAIN` takes far less than a millisecond, so `running_ms` is zero.

The loop ends only when the client reads enough data for the flush to complete, or when the connection breaks and the flush fails with a fatal error. A client that keeps the connection open and does not read controls how long the loop runs.

Each TCP worker is a single thread that handles all of its connections in one event loop. `tcp_handle()` calls `knot_tls_send()` synchronously from that loop, so a worker that spins in the send loop does not return to `tcp_wait_for_events()`. The sweep that closes inactive connections after `tcp-idle-timeout` runs in the same loop and cannot fire either. The listening sockets of the plain TCP and TLS interfaces are registered in the same workers, which is why plain TCP service is lost together with DoT.

The plain TCP send path is not affected: `net_dns_tcp_send()` is called with the `tcp-io-timeout` value and gives up when it expires.

---

## Indicators

The following indicators are derived from the source code analysis above:

- TCP worker threads of `knotd` at 100% CPU while the server answers few or no TCP and TLS queries. A system call trace of such a thread shows a continuous sequence of send attempts on one socket that fail with `EAGAIN`.
- DoT connections that stay open with a full send queue on the server side and a peer that advertises a zero receive window.
- New TCP and TLS connections that are not accepted, while UDP queries are still answered.

---

## Mitigations

The fix waits for the socket to become writable before each flush attempt and returns a timeout error when the remaining I/O timeout expires:

```diff
--- a/src/libknot/quic/tls.c
+++ b/src/libknot/quic/tls.c
@@ -312,11 +312,19 @@ ssize_t knot_tls_send(knot_tls_conn_t *conn, void *data, size_t size)
 	// Send the buffered data.
 	while (gnutls_record_check_corked(conn->session) > 0) {
 		TIMEOUT_CTX_INIT
+		struct pollfd pfd = {
+			.fd = conn->fd,
+			.events = POLLOUT
+		};
+		if (poll(&pfd, 1, *timeout_ptr) == 0) {
+			return KNOT_ETIMEOUT;
+		}
 		int ret = gnutls_record_uncork(conn->session, 0);
 		if (ret < 0 && gnutls_error_is_fatal(ret) != 0) {
 			return ret == GNUTLS_E_TIMEDOUT ? KNOT_ETIMEOUT :
 			                                  KNOT_NET_ESEND;
 		}
+
 		TIMEOUT_CTX_UPDATE
 		gnutls_record_set_timeout(conn->session, timeout);
 	}
```

With the fix, the worker sleeps in `poll()` instead of spinning, and the time spent there is subtracted from the timeout. When the client does not read within the I/O timeout, `knot_tls_send()` returns `KNOT_ETIMEOUT`, and `tcp_handle()` treats this as a failed send and closes the connection.

The 3.5.10 and 3.6.2 release notes list the fix as: "libknot: unbounded write-backpressure busy-spin in the DoT send path".

- Upstream fix (3.6 branch): [`2840816c2356`](https://github.com/CZ-NIC/knot/commit/2840816c2356ab3c5788bc404c2f5b13994026af) – tls: add poll() to send loop to avoid busy-looping if client is not consuming data
- Upstream fix (3.5 branch): [`9c7ab007d9a5`](https://github.com/CZ-NIC/knot/commit/9c7ab007d9a51872ab6b0ea59063857db49d36d0)
- Released in [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html) and [Knot DNS 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS) (2026-10-21)

---

## Recommendations

- Upgrade to Knot DNS 3.5.10, 3.6.2 or later, or backport the upstream fix listed above. Installations on the 3.4 branch should move to a fixed branch.
- Until the upgrade is done, disable DNS over TLS (`listen-tls`) where it is not needed, or restrict access to the DoT port to trusted peers, for example to the secondaries that use zone transfers over TLS.
- Do not rely on `tcp-io-timeout` or `tcp-idle-timeout` as a workaround. Neither of them ends the loop in vulnerable versions.
- Monitor the CPU usage of the TCP worker threads and the availability of DNS over TCP.

---

## Timeline

- 2026-10-13 – Fix authored upstream (author date of the fix commits)
- 2026-10-17 – Fix committed to the 3.5 and 3.6 release branches
- 2026-10-21 – Knot DNS 3.5.10 and 3.6.2 released with the fix
- 2026-12-21 – CVE-2026-156852 published (CNA: VulnCheck)
- 2026-12-22 – Public advisory released

---

## References

- Upstream fix: [tls: add poll() to send loop to avoid busy-looping if client is not consuming data (3.6)](https://github.com/CZ-NIC/knot/commit/2840816c2356ab3c5788bc404c2f5b13994026af), [3.5](https://github.com/CZ-NIC/knot/commit/9c7ab007d9a51872ab6b0ea59063857db49d36d0)
- Release notes: [Knot DNS 3.6.2](https://www.knot-dns.cz/2026-10-21-version-362.html), [NEWS for 3.6.2](https://github.com/CZ-NIC/knot/blob/v3.6.2/NEWS), [NEWS for 3.5.10](https://github.com/CZ-NIC/knot/blob/v3.5.10/NEWS)
- Vulnerable code: [`knot_tls_send()` in Knot DNS 3.6.0](https://github.com/CZ-NIC/knot/blob/v3.6.0/src/libknot/quic/tls.c#L298-L311)
- CVE record: [CVE-2026-156852](https://www.cve.org/CVERecord?id=CVE-2026-156852)
- VulnCheck advisory: [Knot DNS 3.4.0 before 3.5.10 and 3.6.0 before 3.6.2 DoS via knot_tls_send()](https://www.vulncheck.com/advisories/knot-dns-3.4.0-before-3.5.10-and-3.6.0-before-3.6.2-dos-via-knot-tls-send)
- Marlink Cyber Security Advisory: [MCSAID-2026-049](https://github.com/marlinkcyber/advisories/blob/main/advisories/MCSAID-2026-049-knot-dns-dot-send-busy-loop-denial-of-service.md)
- Software: [Knot DNS](https://github.com/CZ-NIC/knot)
