# Graphviz: Heap Out-of-Bounds Write in `agstrcanon_bytes()` Buffer Sizing

- **Advisory ID:** MCSAID-2025-020
- **CVE ID:** [CVE-2025-71483](https://www.cve.org/CVERecord?id=CVE-2025-71483)
- **Reported:** 2025-10-29
- **Published:** 2026-12-22
- **Severity:** High (CVSS 7.8 – CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H)
- **CVSS 4.0:** 8.5 (CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)
- **Vulnerability type:** Heap out-of-bounds write (off-by-one) leading to potential memory corruption
- **Current state:** Fix released by vendor in Graphviz 14.1.3
- **Exploitation:** Easy, not seen in the wild
- **Software:** [Graphviz](https://gitlab.com/graphviz/graphviz)
- **CWE:** [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- **Discovered by:** Vlatko Kosturjak of Marlink Cyber

---

## Summary

Graphviz before 14.1.3 miscalculates the size of the buffer used to canonicalize strings when a graph is written back in DOT-like output formats. `agstrcanon_bytes()` (`lib/cgraph/agstrcanon.h`) returns `2 * strlen(str) + 2`, which leaves no room for the terminating NUL byte in the worst case. Canonicalizing an empty HTML-like string (`<>`), or a string in which every character needs escaping, writes one byte past the end of an exactly-sized heap allocation.

The condition is reachable from a crafted DOT file that contains such an attribute value and is written with a textual output format such as `-Tdot`.

---

## Affected Versions

| Version | Status |
|---------|--------|
| Graphviz < 14.1.3 | Vulnerable |
| git master at commit `730974fb9ac4` (tested) | Vulnerable |
| Graphviz 14.1.3 and later | Fixed |

The CVE record lists all Graphviz versions before 14.1.3 as affected. The upstream changelog describes the out-of-bounds write as a regression in Graphviz 13.0.1: the miscount itself is much older, but it was harmless while the canonicalization buffer was at least `BUFSIZ` bytes large. It became a real overflow once the shared scratch buffers were replaced by heap allocations of exactly `agstrcanon_bytes()` bytes.

---

## Impact

An attacker who can get a crafted DOT file processed and written back in DOT format can make the writer store one NUL byte past the end of a heap allocation. The overflowing byte is always zero and the overflow is always exactly one byte, which limits what an attacker controls, but it corrupts heap metadata or an adjacent object depending on the allocator and the allocation size. The practical consequences are a crash (denial of service) or heap corruption with potential impact on integrity and confidentiality. Code execution has not been demonstrated.

The helper is shared by several writers (the cgraph DOT writer, the plain-format writer, node/port and cluster name output, and `gvpr`), so the same miscount applies wherever an exactly-sized buffer from `agstrcanon_bytes()` is used.

---

## Exploitation

Exploitation requires that a victim, or an automated service, lays out an attacker-supplied graph with the `dot` layout engine (the default engine of the `dot` command). No special command-line options, privileges or configuration are needed. In addition to laying out the graph, the output must be produced in a format that canonicalizes attribute strings, for example `-Tdot` (also `-Tcanon`, `-Txdot` or `-Tplain`).

Typical exposure points are services and tools that render user-supplied DOT: documentation generators, wiki and issue-tracker plugins, CI pipelines, diagram-as-code tooling and any application that calls `gvLayout()`/`gvLayoutJobs()` from `libgvc` on untrusted input. We are not aware of exploitation in the wild.

---

## Details

### Root cause

`agstrcanon_bytes()` is meant to return the maximum number of bytes `agstrcanon()` can produce for a given string:

`lib/cgraph/agstrcanon.h` ([Graphviz 14.1.2, lines 10–18](https://gitlab.com/graphviz/graphviz/-/blob/14.1.2/lib/cgraph/agstrcanon.h#L10-L18)):

```c
/// how many bytes are needed to canonicalize the given string
static inline size_t agstrcanon_bytes(const char *str) {
  return 2 * strlen(str) + 2;
}

/// get a buffer suitable for passing into `agstrcanon`
static inline char *agstrcanon_buffer(const char *str) {
  return gv_alloc(agstrcanon_bytes(str));
}
```

The worst case is in fact one byte larger: every input character may be escaped (`2 * strlen(str)`), the result is wrapped in a pair of quotes or angle brackets (`+ 2`), and it is NUL-terminated (`+ 1`). The DOT writer allocates exactly the returned size and canonicalizes into it:

`lib/cgraph/write.c` ([Graphviz 14.1.2, lines 206–243](https://gitlab.com/graphviz/graphviz/-/blob/14.1.2/lib/cgraph/write.c#L206-L243)):

```c
/**
 * Canonicalize html strings.
 */
static char *agcanonhtmlstr(const char *arg, char *buf)
{
    sprintf(buf, "<%s>", arg);
    return buf;
}

/**
 * canonicalize a string for printing.
 * Unsafe if buffer is not large enough.
 */
char *agstrcanon(char *arg, char *buf)
{
    if (aghtmlstr(arg))
        return agcanonhtmlstr(arg, buf);
    else
        return _agstrcanon(arg, buf);
}

static int _write_canonstr(Agraph_t *g, iochan_t *ofile, char *str, bool chk) {

    // maximum bytes required for canonicalized string
    const size_t required = agstrcanon_bytes(str);

    // allocate space to stage the canonicalized string
    char *const scratch = malloc(required);
    if (scratch == NULL) {
        return EOF;
    }

    char *const canonicalized =
      chk ? agstrcanon(str, scratch) : _agstrcanon(str, scratch);
    const int rc = ioput(g, ofile, canonicalized);
    free(scratch);
    return rc;
}
```

For an empty HTML-like string, `required` is `2`, while `sprintf(buf, "<%s>", arg)` stores three bytes (`<`, `>` and the terminating NUL). The NUL byte lands one byte past the end of the `malloc(2)` allocation. The same happens for a non-empty string consisting only of characters that must be escaped.

### Proof of Concept

The input reported in [#2743](https://gitlab.com/graphviz/graphviz/-/issues/2743) (`crash_01.dot`) contains empty HTML-like attribute values (`0=<>` and `l=<>`) and is written back with `-Tdot`:

```dot
digraph{0[0=0]{0[0=0]{0[0=0l=0]}}[0=0]0->2[0=<>minlen=60000l=<>]}
```

The exact bytes of the input can be recreated from the base64 encoding attached to the report:

```bash
base64 -d > crash_01.dot <<'EOF'
ZGlncmFwaHswWzA9MF17MFswPTBdezBbMD0wbD0wXX19WzA9MF0wLT4yWzA9PD5taW5sZW49NjAw
MDBsPTw+XX0=
EOF
```

Command used to reproduce (ASan build of `dot`):

```bash
ASAN_OPTIONS='abort_on_error=1:symbolize=1:detect_leaks=0' LSAN_OPTIONS='detect_leaks=0' /htp/graphviz/graphviz-git/cmd/dot/.libs/dot_static -Kdot -Tdot /htp/graphviz/graphviz/afl/crashes/dedup/min/crash_01.dot
```

### Observed behaviour

On the tested build this input does not reach the writer: it first overflows the stack in `dfs_cutval()` during layout, which is the trace attached to #2743 and is tracked as CVE-2025-71482 ([MCSAID-2025-019](./MCSAID-2025-019-graphviz-uncontrolled-recursion-dfs-cutval.md)). We therefore have no separate AddressSanitizer trace for the one-byte write.

The write was identified by the Graphviz maintainers while working on #2743: once the recursion no longer overflowed, the same test input (`tests/2743.dot` in the upstream repository) triggered the out-of-bounds write in the canonicalization buffer for its empty string. The description above is based on the upstream analysis, the fix commit and the source of the affected releases.

Build and test platform: Ubuntu 24.04.3, Graphviz git master (commit `730974fb9ac4`), `dot_static` built with `-fsanitize=address`. Line numbers in the sanitizer output refer to that commit and can differ from the release source excerpts shown above.

---

## Mitigations

The fix accounts for the terminating NUL byte:

```diff
--- a/lib/cgraph/agstrcanon.h
+++ b/lib/cgraph/agstrcanon.h
@@ -9,7 +9,7 @@
 
 /// how many bytes are needed to canonicalize the given string
 static inline size_t agstrcanon_bytes(const char *str) {
-  return 2 * strlen(str) + 2;
+  return 2 * strlen(str) + 3;
 }
 
 /// get a buffer suitable for passing into `agstrcanon`
```

The 14.1.3 changelog lists it as: "Canonicalizing an empty string or a string entirely made up of characters needing escaping no longer triggers an out-of-bounds memory write. This was a regression in Graphviz 13.0.1. #2743".

- Upstream fix: [`f96faf64a5b3`](https://gitlab.com/graphviz/graphviz/-/commit/f96faf64a5b3ebfd474e42e31975c58c1cc3fc68) – cgraph agstrcanon_bytes: fix count of bytes needed for canonicalizing a string
- Released in [Graphviz 14.1.3](https://gitlab.com/graphviz/graphviz/-/releases/14.1.3) (2026-03-02)

---

## Recommendations

- Upgrade to Graphviz 14.1.3 or later, or backport the upstream fix listed above.
- Applications that call `agstrcanon()` directly should size the destination buffer with the fixed `agstrcanon_bytes()` (or `agstrcanon_buffer()`) rather than with their own arithmetic.
- Do not run unpatched versions of `dot` (or applications embedding `libgvc`) on DOT files from untrusted sources.
- Where untrusted graphs must be rendered (web services, documentation and CI pipelines, wiki or chat integrations), run the layout in a separate, sandboxed and resource-limited process so that a crash or memory corruption cannot affect the calling application.

---

## Timeline

- 2025-10-29 – Vulnerability reported to the Graphviz maintainers (GitLab issue #2743)
- 2026-02-28 – Fix committed upstream (`f96faf64`); issue #2743 closed
- 2026-03-02 – Graphviz 14.1.3 released with the fix
- 2026-12-17 – CVE-2025-71483 published (CNA: VulnCheck)
- 2026-12-22 – Public advisory released

---

## References

- GitLab issue: [#2743 – AddressSanitizer: stack-overflow lib/common/ns.c:1068 in dfs_cutval](https://gitlab.com/graphviz/graphviz/-/issues/2743)
- Upstream fix: [cgraph agstrcanon_bytes: fix count of bytes needed for canonicalizing a string](https://gitlab.com/graphviz/graphviz/-/commit/f96faf64a5b3ebfd474e42e31975c58c1cc3fc68)
- Release: [Graphviz 14.1.3](https://gitlab.com/graphviz/graphviz/-/releases/14.1.3)
- CVE record: [CVE-2025-71483](https://www.cve.org/CVERecord?id=CVE-2025-71483)
- VulnCheck advisory: [Graphviz before 14.1.3 Heap Out-of-Bounds Write via agstrcanon_bytes](https://www.vulncheck.com/advisories/graphviz-before-14.1.3-heap-out-of-bounds-write-via-agstrcanon-bytes)
- Marlink Cyber Security Advisory: [MCSAID-2025-020](https://github.com/marlinkcyber/advisories/blob/main/advisories/MCSAID-2025-020-graphviz-heap-out-of-bounds-write-agstrcanon-bytes.md)
- Software: [Graphviz](https://gitlab.com/graphviz/graphviz)
