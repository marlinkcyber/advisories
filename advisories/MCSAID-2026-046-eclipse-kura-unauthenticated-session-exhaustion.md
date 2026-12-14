# Eclipse Kura: Unauthenticated HTTP Session Allocation leads to Memory Exhaustion and Denial of Service

- **Advisory ID:** MCSAID-2026-046
- **CVE ID:** [CVE-2026-97891](https://www.cve.org/CVERecord?id=CVE-2026-97891)
- **GHSA ID:** [GHSA-4pwp-99h8-c44j](https://github.com/eclipse-kura/kura/security/advisories/GHSA-4pwp-99h8-c44j)
- **Published:** 2026-11-10
- **Severity:** High (CVSS 4.0: 8.8 – CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:H/SC:N/SI:L/SA:N)
- **Vulnerability type:** Uncontrolled resource consumption, allocation of resources without limits or throttling, Denial of Service (DoS)
- **Current state:** Fix released in Eclipse Kura 5.6.3
- **Software:** [Eclipse Kura](https://github.com/eclipse-kura/kura)
- **CWE:** [CWE-770: Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html), [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html)
- **Discovered by:** Ana Kapulica (ljoer) of Marlink Cyber

---

## Summary

The Eclipse Kura Web Console creates an HTTP session for requests to its built-in authentication endpoints before checking the HTTP method, parsing a valid request, or authenticating the user. An unauthenticated client that does not return the session cookie can cause new sessions to accumulate without an application-level allocation limit.

A plain GET to `/admin/login/password` is sufficient to allocate a session even though the endpoint rejects the method with `405 Method Not Allowed`. With the default configuration, unused sessions remain live for a 15-minute inactivity period. Sustained allocation can exhaust memory and terminate the Kura process.

The original reproduction used an unmodified official Kura 5.6.2 Docker image with a 1 GiB container memory limit. The container was OOM-killed after 61.382 seconds.

---

## Affected Versions

| Version | Status |
|---------|--------|
| Eclipse Kura 5.0.0 through 5.6.2 | Vulnerable, according to the official CVE record |
| Eclipse Kura 5.6.2 | Vulnerable (reproduced) |
| Eclipse Kura 5.6.3 | Fixed |

The published CVE covers the built-in authentication endpoints `/admin/auth`, `/admin/login/password`, and `/admin/login/cert`. The original reproduction specifically tested `/admin/login/password` on Kura 5.6.2.

Confirmed test artifact:

- **Tag:** `KURA_5.6.2_RELEASE`
- **Commit:** `42ecc87c4dca3e4e11d4181493506d822f92aa6f`
- **Image:** `eclipsekura/kura:5.6.2-alpine-x86_64`
- **Image digest:** `sha256:a809d74e3c8aa0546063e027adb89b395a42e07b2b7876b1c9b6e7f4c31ad87d`

---

## Impact

Any unauthenticated host able to reach the vulnerable HTTPS management interface can cause memory exhaustion and terminate the Kura process. Valid credentials and user interaction are not required.

Because the Web Console runs within Kura, the effect extends beyond loss of access to the login page: process termination can interrupt the gateway's device-management and automation services.

The native systemd service uses `Restart=on-failure`. Sustained requests could therefore repeatedly exhaust the restarted process and keep the gateway in a restart loop. The original container test demonstrated process termination; the restart-loop scenario follows from the native service configuration.

---

## Exploitation

The attacker needs network access to the Web Console authentication endpoints. Session allocation takes place before authentication and also occurs for unsupported requests.

The server returns a session identifier in a `JSESSIONID` cookie. When the client does not send that cookie back, later requests can allocate additional sessions rather than reuse the existing one. The inactivity timeout eventually expires unused sessions, but it does not cap the number that can accumulate before expiration.

---

## Details

### Affected code

Paths below are relative to the Eclipse Kura repository at commit `42ecc87c4dca3e4e11d4181493506d822f92aa6f`:

- [`kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/Console.java`](https://github.com/eclipse-kura/kura/blob/42ecc87c4dca3e4e11d4181493506d822f92aa6f/kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/Console.java#L390-L439): `initSessionContext()` and `createSession()`.
- [`kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/session/CreateSessionSecurityHandler.java`](https://github.com/eclipse-kura/kura/blob/42ecc87c4dca3e4e11d4181493506d822f92aa6f/kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/session/CreateSessionSecurityHandler.java#L24-L30): `handleSecurity()`.
- [`kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/ConsoleOptions.java`](https://github.com/eclipse-kura/kura/blob/42ecc87c4dca3e4e11d4181493506d822f92aa6f/kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/ConsoleOptions.java#L42-L47): default session inactivity timeout.

### Root cause

`Console.initSessionContext()` routes built-in authentication paths through `CreateSessionSecurityHandler`. Its `handleSecurity()` method unconditionally performs:

```java
Console.instance().createSession(request);

return true;
```

`Console.createSession()` obtains or creates a session and sets its inactivity timeout:

```java
final HttpSession session = request.getSession();

session.setMaxInactiveInterval(this.sessionMaxInactiveInterval * 60);
```

The allocation precedes the servlet's method rejection, valid GWT RPC parsing, and authentication. Rejecting a request later does not undo the session created by the routing handler.

Sessions remain referenced by the server while waiting to expire. Garbage collection therefore cannot reclaim them merely because the client has discarded the cookie. The security issue is the unrestricted allocation of retained server-side state for requests that never enter a valid authentication flow.

---

## Reproduction

### Original test environment

The original research used the official Kura 5.6.2 image identified above, with the HTTPS management interface bound to loopback. Container limits were 1 GiB of memory, 1280 MiB of memory plus swap, two CPUs, and 512 processes.

### Observed session allocation

An unauthenticated GET to the password endpoint returned both:

```http
HTTP/1.1 405 Method Not Allowed
Set-Cookie: JSESSIONID=...; Path=/; Secure; HttpOnly
```

### Retained heap measurements

In a separate instrumented run, 50,000 requests that did not return the session cookie left exactly:

| Object type | Live instances |
|-------------|---------------:|
| Jetty `SessionData` | 50,000 |
| Equinox `HttpSessionAdaptor` | 50,000 |

After forced garbage collection, retained heap had increased by 76,777 KiB, approximately 1.50 KiB per request. These measurements show retained session state, rather than only temporary allocations while requests are processed.

### Process termination

The unmodified official image was OOM-killed after 61.382 seconds. The original request generator reported:

```text
314229 requests in 1.02 minutes, 105.96 MB read
Requests per second: 5116.54
```

The recorded container state was:

```text
Status=exited Exit=137 OOMKilled=true
```

The 1 GiB limit applied to the container, not an explicitly configured 1 GiB Java heap. The observed termination was a container OOM kill; no Java `OutOfMemoryError` trace is asserted here. Timing and request rate describe this test environment rather than a universal threshold.

---

## Indicators

**On the management interface:**

- Repeated requests to authentication endpoints without reuse of the returned session cookie.
- On the tested password endpoint, `405 Method Not Allowed` responses that also set a fresh `JSESSIONID`.

**On the gateway:**

- Increasing live HTTP session counts and retained heap during unauthenticated requests.
- Out-of-memory termination of the Kura process, or `OOMKilled=true` in the tested container setup.
- Repeated Kura restarts where the native service's restart policy is active.

---

## Mitigations

[Eclipse Kura 5.6.3](https://github.com/eclipse-kura/kura/releases/tag/KURA_5.6.3_RELEASE) includes the Web Console session-lifecycle changes in commit [7c8f94321187dc1f8fc2820ef7002405ecadced9](https://github.com/eclipse-kura/kura/commit/7c8f94321187dc1f8fc2820ef7002405ecadced9).

The released changes:

- Remove advance session allocation from the routing handler for the built-in authentication paths.
- Create the password-login session after successful credential validation.
- Bound unauthenticated sessions created for extension login servlets, reserving capacity before allocation. The `kura.web.console.session.max.unauthenticated.count` property defaults to 128.

These behaviors were checked in the 5.6.3 release source. The historical crash results above describe the original 5.6.2 reproduction, not a new execution against the fixed release.

---

## Recommendations

- Upgrade affected installations to Eclipse Kura 5.6.3 or a later supported release containing the fix.
- Restrict the HTTPS management interface to trusted management networks.
- Apply request-rate limits as an additional protection where appropriate.
- Monitor session counts, memory use, OOM events, and repeated service restarts. A shorter session timeout alone does not impose an allocation cap.

---

## Timeline

- 2026-10-26 – Session-lifecycle fix committed to the 5.6 release line.
- 2026-11-09 – Eclipse Kura 5.6.3 released.
- 2026-11-10 – CVE-2026-97891 published.

---

## References

- Vendor advisory: [GHSA-4pwp-99h8-c44j](https://github.com/eclipse-kura/kura/security/advisories/GHSA-4pwp-99h8-c44j)
- CVE record: [CVE-2026-97891](https://www.cve.org/CVERecord?id=CVE-2026-97891)
- Eclipse CNA record: [CVE-2026-97891.json](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/97xxx/CVE-2026-97891.json)
- Fixed release: [Eclipse Kura 5.6.3](https://github.com/eclipse-kura/kura/releases/tag/KURA_5.6.3_RELEASE)
- Fix commit: [7c8f94321187dc1f8fc2820ef7002405ecadced9](https://github.com/eclipse-kura/kura/commit/7c8f94321187dc1f8fc2820ef7002405ecadced9)
- Released session routing and limits: [Console.java in Kura 5.6.3](https://github.com/eclipse-kura/kura/blob/KURA_5.6.3_RELEASE/kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/Console.java#L398-L511)
- Released password authentication flow: [GwtPasswordAuthenticationServiceImpl.java in Kura 5.6.3](https://github.com/eclipse-kura/kura/blob/KURA_5.6.3_RELEASE/kura/org.eclipse.kura.web2/src/main/java/org/eclipse/kura/web/server/GwtPasswordAuthenticationServiceImpl.java#L49-L67)
- Native service restart policy: [kura.service in Kura 5.6.2](https://github.com/eclipse-kura/kura/blob/42ecc87c4dca3e4e11d4181493506d822f92aa6f/kura/distrib/src/main/resources/common/kura.service)
- Research writeup: [How rejected login requests exhausted Eclipse Kura's memory](https://ljoer.dev/2026/11/10/eclipse-kura-session-exhaustion/)
- Software: [Eclipse Kura](https://github.com/eclipse-kura/kura)

