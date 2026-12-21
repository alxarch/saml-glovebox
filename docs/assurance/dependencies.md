# Advisories for the libraries of the executable

The executable has the code of Fil-C and of five libraries. This file records the check of
each version in `mk/filc.mk` and `mk/deps/` against the published security advisories. Do the check
again before each release ([DEVELOPMENT.md](../../DEVELOPMENT.md), "Versioned executable
releases"), and change the date, the versions and the tables.

Last check: 2026-12-21.

## Result

Each version is the newest stable release of its project on that date. No advisory that was
found is for code that the executable uses.

| Component | Newest stable release | Advisories for this version |
| --- | --- | --- |
| OpenSSL 4.1.1 | Yes, 2026-12-01 | None. The 16 vulnerabilities that the project lists for 4.1.0 are fixed in 4.1.1 |
| libxml2 2.15.4 | Yes, 2026-09-01 | 9 with no release that fixes them. The executable does not use the code: see below |
| xmlsec 1.3.13 | Yes, 2026-10-26. 1.3.14 is a release candidate | None |
| zlib 1.4 | Yes, 2026-11-05 | None. CVE-2026-85091 is for 1.2.11 to 1.3.2 |
| yyjson 0.13.0 | Yes, 2026-09-08 | None. GHSA-f4vc-345x-4mvm is fixed in 0.13.0 |
| Fil-C 0.687 | Yes, 2026-10-23 | None for Fil-C. 4 for the musl libc that it has: see below |

## libxml2 2.15.4

A function that the executable does not have was removed by the link: no code calls it. The
names come from `nm` on the executable before `strip`.

| Advisory | Cause | Why the executable is not affected |
| --- | --- | --- |
| CVE-2026-137067 | A reader with DTD validation is used again | The build has no validation (`--without-valid`), and the executable has no `xmlValidatePopElement` |
| CVE-2026-137068, CVE-2026-137069 | An `xmlTextReader` is used for a second document | `open_feed_reader` in `src/xml/stream.cpp` makes a new reader for each read of a feed |
| CVE-2026-137072 | A document of `xmlTextReaderCurrentDoc` is released before the reader | The executable does not have the function |
| CVE-2026-137073, CVE-2026-137074 | `xmlReaderNewWalker` on a reader that was used | The executable does not have the function |
| CVE-2026-137075 | `xmlBufferAddHead` on a buffer with no storage | The executable does not have the function |
| CVE-2026-137082 | A parser context is used with SAX1 and then without it | The build has no SAX1 (`--without-sax1`) |

These records are for parts of libxml2 that the build does not have. The two of OSV are reports of
OSS-Fuzz, and name no release that fixes them.

| Record | Part | Option of the build |
| --- | --- | --- |
| CVE-2026-74860 | The Python bindings | `--without-python` |
| CVE-2026-156182 | `xmlRegExecPushStringInternal`, the regular expressions | `--without-regexps` |
| OSV-2021-777 | `xmlXIncludeCopyXPointer` | `--without-xinclude` |
| OSV-2024-698 | `htmlSaveFileFormat` | `--without-html` |

A change that uses an `xmlTextReader` again, or that calls one of these functions, makes the
row wrong.

## The musl libc of Fil-C 0.687

Fil-C has its own copy of musl 1.2.4. These advisories are for versions after 1.2.4 too, so
the copy can have the defect.

| Advisory | Cause | Why the executable is not affected |
| --- | --- | --- |
| CVE-2025-26519, CVE-2026-6042 | `iconv` | The executable does not have the function: libxml2 is built with `--without-iconv` |
| CVE-2026-107891 | `regcomp` with a regular expression that is not trusted | The executable does not have the function |
| CVE-2026-40200 | `qsort` of a very large array: on a 64-bit machine, more items than the 64th Leonardo number | The executable has `qsort`, but no such array fits in memory |

## How the check is made

1. Compare each version with the releases of its project. The workflow `update` does this
   each day and opens a pull request.
2. Ask [OSV](https://osv.dev) for the commit of the tag of each version.
3. Read the lists of the projects: the
   [vulnerabilities of OpenSSL](https://openssl-library.org/news/vulnerabilities/) and the
   GitHub advisories of xmlsec, zlib, yyjson and Fil-C.
4. Search the [NVD](https://nvd.nist.gov/vuln/search) for the name of each component, and for
   `musl libc`. OSV and the projects do not have each advisory for musl.
5. For an advisory with no fixed release, find if the executable has the code: the options of
   the build in `mk/deps/`, the calls in `src/`, and the names that `nm` gives for
   `build/release/saml-glovebox.unstripped`.

The check finds only advisories that are published. Fil-C had no published advisory and no
record in OSV or the NVD, so for Fil-C the result says little more than that the version is
the newest one.
