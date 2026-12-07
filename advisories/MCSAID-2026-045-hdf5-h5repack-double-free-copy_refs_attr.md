# HDF5: Double Free in h5repack `copy_refs_attr`

- **Advisory ID:** MCSAID-2026-045
- **CVE ID:** [CVE-2026-102935](https://www.cve.org/CVERecord?id=CVE-2026-102935)
- **Product:** [HDF5](https://github.com/HDFGroup/hdf5)
- **Published:** 2026-11-25
- **Fixed:** Fixed in commit [17a229f095a7980d9d89e12ecae62018c437f104](https://github.com/HDFGroup/hdf5/commit/17a229f095a7980d9d89e12ecae62018c437f104) (PR [#6670](https://github.com/HDFGroup/hdf5/pull/6670), merged into `develop` on 2026-10-05)
- **Severity:** High (Memory corruption / crash)
- **CWE:** [CWE-415: Double Free](https://cwe.mitre.org/data/definitions/415.html)
- **Vendor advisory:** [GHSA-gxw2-rpgf-4vp8](https://github.com/HDFGroup/hdf5/security/advisories/GHSA-gxw2-rpgf-4vp8)
- **Discovered by:** Vlatko Kosturjak of Marlink Cyber

---

## Summary

The `h5repack` tool shipped with HDF5 contains a double free vulnerability in the `copy_refs_attr()` function (`tools/src/h5repack/h5repack_refs.c`). Running `h5repack` on a specially crafted HDF5 file causes the same heap allocation to be freed twice while duplicating reference-valued attributes. This results in a denial-of-service condition and potential memory corruption.

---

## Affected Versions

| Version / Commit  | Status                                |
| ----------------- | ------------------------------------- |
| 2.0.0 and earlier | Vulnerable                            |
| 1.14.6 | Vulnerable (tested)                            |
| develop branch at commit [13ee56c5d3f14c9afbd15ccea9b33892c48f4b1e](https://github.com/HDFGroup/hdf5/commit/13ee56c5d3f14c9afbd15ccea9b33892c48f4b1e) | Vulnerable (tested) |
| prior to commit 17a229f095a7980d9d89e12ecae62018c437f104  | Vulnerable             |
| commit 17a229f095a7980d9d89e12ecae62018c437f104 applied  | Not vulnerable |

The issue was confirmed with ASAN builds of the 1.14.6 and 2.0.0 release tarballs and of the latest git commit (develop branch) at the time of reporting.
The vendor advisory lists affected versions as `<= 2.0.0`. The fix was merged into the `develop` branch in commit 17a229f095a7980d9d89e12ecae62018c437f104 (PR [#6670](https://github.com/HDFGroup/hdf5/pull/6670)); releases up to and including 2.0.0 do not contain it.

---

## Technical Details

When repacking a file, `h5repack` copies object references through `do_copy_refobjs()`, which calls `copy_refs_attr()` to duplicate reference-valued attributes. In `copy_refs_attr()` (in `h5repack_refs.c`), the cleanup code frees both `buf` and `refbuf` even when they alias the same allocation (or when cleanup runs twice), leading to a double free.

The buffer is allocated at `h5repack_refs.c:648`, freed at `h5repack_refs.c:778` and freed again at `h5repack_refs.c:780`.

The fix (PR [#6670](https://github.com/HDFGroup/hdf5/pull/6670), "Harden h5repack") resets `buf`, `refbuf`, `ref_comp_index` and `ref_comp_size` to `NULL` at the start of each attribute iteration in `copy_refs_attr()` and changes the cleanup code to free the allocation only once when `refbuf` and `buf` point to the same memory. It also adds missing cleanup in `do_copy_refobjs()` to address memory leaks.

Under AddressSanitizer (ASan), the flaw is reproducible, showing an “attempting double-free” error.

Full Asan Output:
```
$ ./bin/h5repack heap.bin /tmp/heap-repacked.h5
=================================================================
==2825948==ERROR: AddressSanitizer: attempting double-free on 0x502000076db0 in thread T0:
    #0 0x79ddcd6fc4d8 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52
    #1 0x5a25a4784bb0 in copy_refs_attr /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:780
    #2 0x5a25a4788c49 in do_copy_refobjs /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:326
    #3 0x5a25a47735dd in copy_objects /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_copy.c:335
    #4 0x5a25a479826c in h5repack /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack.c:53
    #5 0x5a25a4764c61 in main /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_main.c:1037
    #6 0x79ddcc02a1c9 in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58
    #7 0x79ddcc02a28a in __libc_start_main_impl ../csu/libc-start.c:360
    #8 0x5a25a4764dc4 in _start (/htp/netinstall/hdf5-git/buildasan/bin/h5repack+0x11dc4) (BuildId: 11ef399e87e39a636308055d58ab72fd962b8469)

0x502000076db0 is located 0 bytes inside of 16-byte region [0x502000076db0,0x502000076dc0)
freed by thread T0 here:
    #0 0x79ddcd6fc4d8 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52
    #1 0x5a25a4785cde in copy_refs_attr /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:778
    #2 0x5a25a4788c49 in do_copy_refobjs /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:326
    #3 0x5a25a47735dd in copy_objects /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_copy.c:335
    #4 0x5a25a479826c in h5repack /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack.c:53
    #5 0x5a25a4764c61 in main /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_main.c:1037
    #6 0x79ddcc02a1c9 in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58
    #7 0x79ddcc02a28a in __libc_start_main_impl ../csu/libc-start.c:360
    #8 0x5a25a4764dc4 in _start (/htp/netinstall/hdf5-git/buildasan/bin/h5repack+0x11dc4) (BuildId: 11ef399e87e39a636308055d58ab72fd962b8469)

previously allocated by thread T0 here:
    #0 0x79ddcd6fd9c7 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69
    #1 0x5a25a47831fa in copy_refs_attr /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:648
    #2 0x5a25a4788c49 in do_copy_refobjs /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_refs.c:326
    #3 0x5a25a47735dd in copy_objects /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_copy.c:335
    #4 0x5a25a479826c in h5repack /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack.c:53
    #5 0x5a25a4764c61 in main /htp/netinstall/hdf5-git/tools/src/h5repack/h5repack_main.c:1037
    #6 0x79ddcc02a1c9 in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58
    #7 0x79ddcc02a28a in __libc_start_main_impl ../csu/libc-start.c:360
    #8 0x5a25a4764dc4 in _start (/htp/netinstall/hdf5-git/buildasan/bin/h5repack+0x11dc4) (BuildId: 11ef399e87e39a636308055d58ab72fd962b8469)

SUMMARY: AddressSanitizer: double-free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52 in free
==2825948==ABORTING
Aborted
```

---

## Impact

An attacker who can get a victim (or an automated pipeline) to run `h5repack` on a crafted HDF5 file can trigger a double free in the tool. This results in a crash (denial of service) and potential heap memory corruption.

---

## Proof of Concept

Compile HDF5 with ASAN enabled:

```
mkdir buildasan && cd buildasan
cmake -DENABLE_ASAN=ON   -DCMAKE_CXX_FLAGS="-fsanitize=address -O1 -fno-omit-frame-pointer -g"   -DCMAKE_C_FLAGS="-fsanitize=address -O1 -fno-omit-frame-pointer -g"   -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address -g"   -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address -g" -DCMAKE_INSTALL_PREFIX=/htp/hdf5-1.14.6-opt -DHDF5_ENABLE_ROS3_VFD=ON -DHDF5_ENABLE_LIBCURL=ON ..
make
```

Run `h5repack` on the crafted input file:

```
$ ./bin/h5repack heap.bin /tmp/heap-repacked.h5
```

The crafted input file (`heap.bin`) is attached to the vendor advisory [GHSA-gxw2-rpgf-4vp8](https://github.com/HDFGroup/hdf5/security/advisories/GHSA-gxw2-rpgf-4vp8) as a base64-encoded zip archive.

---

## Mitigation

Update to an HDF5 version that includes commit [17a229f095a7980d9d89e12ecae62018c437f104](https://github.com/HDFGroup/hdf5/commit/17a229f095a7980d9d89e12ecae62018c437f104) (PR [#6670](https://github.com/HDFGroup/hdf5/pull/6670)), or apply that patch to `tools/src/h5repack/h5repack_refs.c`.

If updating is not possible:

- Do not run `h5repack` on HDF5 files from untrusted sources.
- Where untrusted files must be processed, run the tool in a sandboxed or otherwise isolated environment.

---

## References

- [GHSA-gxw2-rpgf-4vp8](https://github.com/HDFGroup/hdf5/security/advisories/GHSA-gxw2-rpgf-4vp8)
- [HDFGroup/hdf5 PR #6670: Harden h5repack](https://github.com/HDFGroup/hdf5/pull/6670)
- [Fix commit 17a229f095a7980d9d89e12ecae62018c437f104](https://github.com/HDFGroup/hdf5/commit/17a229f095a7980d9d89e12ecae62018c437f104)
- [CVE-2026-102935](https://www.cve.org/CVERecord?id=CVE-2026-102935)
- [CWE-415: Double Free](https://cwe.mitre.org/data/definitions/415.html)
