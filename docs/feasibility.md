# Feasibility of C++ with Fil-C

A throwaway Docker build made these measurements on 2026-12-01. The build used the
standalone Fil-C 0.687 toolchain on aarch64, in a virtual machine. The build files are not in the repository: step 2 of the implementation
makes the real build from them.

## What the probe does

One C++ program, linked statically with libxmlsec1, libxml2, OpenSSL, libcurl and yyjson.
It signs a small SAML response with xmlsec as a library, verifies it, changes one word and
verifies again. It does one HTTPS GET with libcurl. It reads and writes JSON with yyjson.
It runs in a Debian image that has no Fil-C files.

## Results

| Subject | Result |
| --- | --- |
| Compiler | `fil++`, clang 20.1.8 of Fil-C 0.687 |
| Libraries compiled with Fil-C | OpenSSL 3.6.5 (no assembly code), libxml2 2.15.4, xmlsec 1.3.13 (library only, `--disable-apps`), curl 8.21.0 (HTTP and HTTPS only, threaded resolver), yyjson 0.13.0. No patch was necessary |
| C++ standard | `-std=c++23` works. `__cplusplus` is 202302 |
| Standard library | libc++ 20.1 (static). These work: `std::format`, `std::expected`, `std::ranges`, `std::span`, `std::variant`, `std::optional`, `std::string_view`, `std::filesystem`, `std::thread`, `std::atomic`, `std::chrono`, `std::from_chars`, `std::unique_ptr` with a custom deleter for C handles |
| Exceptions | On by default and they work: throw and catch across functions. An exception that no code catches stops the process with status 133 |
| `-std=c++20` | Compiles all but `std::expected`, which is C++23 |
| Signature | The signature verifies. The changed document does not verify. One verification of the small response takes 0.7 ms |
| HTTPS GET | Works with the CA file of Debian: 0.16 s and 71 MB resident for one process. An `http://` URL is refused when only `https` is permitted |
| Link | Static PIE. The link takes 1.4 s. The compilation of the probe (270 lines) takes 6 s |
| Size of the executable | 84.5 MB with symbols, 61.5 MB after `strip`, 54.5 MB with `-ffunction-sections -fdata-sections -Wl,--gc-sections` and `strip` |
| Start | 0.00 s (below the resolution of `time`). 25.5 MB resident. 1.25 GB of reserved address space (`VmData`) |
| Process with one signature and one verification | 0.01 s, 51 MB resident |
| Time limit | The probe showed that a second thread that calls `_exit(70)` after 300 ms stops a process that is in a loop with no end. The design starts no thread for the time limit and uses the caller's timer and SIGKILL instead (SPECIFICATION.md, section 4.3) |
| Memory error | A read after the end of a `std::vector` stops the process with a Fil-C safety error, status 133 |

## Not used by the design

The probe has libcurl and does an HTTPS GET. The specification now uses no network: the
caller gives metadata as files. Thus the executable will not have libcurl, and probably not
libssl (xmlsec needs only libcrypto). The executable will be smaller than the probe. The
size without them is not measured.

## What does not work, or is not known

- UndefinedBehaviorSanitizer does not link with Fil-C: the toolchain has no
  `libclang_rt.ubsan` library.
- `-fprofile-instr-generate -fcoverage-mapping` compiles and links. A run that writes a
  coverage profile is not verified.
- zlib is not in the probe. The specification uses it for the HTTP-Redirect binding. Step 2
  of the implementation must show that it builds.
- The measurements are for aarch64. The amd64 build is not measured.
- The size of the executable is larger than the `xmlsec1` command
  compiled with Fil-C (38 MB). The causes are libssl, libcurl and the C++ library.

## Measurements of the earlier work that stay valid

They are for the same libraries with Fil-C, from the hand-over notes of the
`xmlsec1 --verify-message` work:

- A process that stays handles a small signed and encrypted response in 7.7 ms. One process
  for each message takes 16.5 ms.
- A process that stays has 45 MB resident after 1000 small messages, and 138 MB after 40
  messages of 1.8 MB.
- `RLIMIT_AS` and `RLIMIT_DATA` below 1.25 GB stop a Fil-C process at start. They cannot
  limit its memory.
- `xmlMemSetup` with an allocator that counts works with Fil-C. The data of libxml2 and
  xmlsec for the worst accepted message was 11 MB.
- With `FUGC_THRESHOLD_MULTIPLIER=1.2` the largest resident memory for the worst messages
  decreased from 131 MB to 87 MB, and the time did not change.
