# Third-party notices: pp-cpp-core

The third-party code this repository carries, and the notices its authors' licences ask to travel with it (pp-specs
cpp-source-layout CS023). Everything under "Shipped" can end up in a consumer's binary or package; a product that pins
this repository joins this file to its own notices.

`third_party/UPSTREAM.json` lists the components, and `scripts/check/check_third_party_notices.py` (pp-cpp-common's
canonical check, copied unchanged) keeps this file in step with it, with the licence files and with the vendored
folders. What the build takes from the repositories it pins (BoringSSL and libsodium from pp-cpp-crypto, zlib and
GoogleTest from pp-cpp-third-party) is in those repositories' own notices.

## Shipped

### curl

- **Version:** 8.11.1 (tag `curl-8_11_1`, commit `75a2079d5c28debb2eaa848ca9430f1fe0d7844c`)
- **Source:** https://curl.se (https://github.com/curl/curl)
- **Licence:** `curl AND ISC AND BSD-3-Clause` (curl's own licence; `lib/inet_ntop.c` and `lib/inet_pton.c`, which the build compiles, are ISC (Internet Software Consortium), and `lib/krb5.c` is BSD-3-Clause (KTH); their notices, quoted below, live in those files' headers. curl's other licences (`LICENSES/`) cover files the build leaves out)
- **In this repository:** `third_party/curl`
- **Changed by pp:** yes, its `CMakeLists.txt` only: it links pp-cpp-crypto's BoringSSL targets instead of claiming `OpenSSL::` names, and its CA sentinels clear the normal variables as well as the cache (`third_party/UPSTREAM.json`).

#### `third_party/curl/COPYING`

```text
COPYRIGHT AND PERMISSION NOTICE

Copyright (c) 1996 - 2024, Daniel Stenberg, <daniel@haxx.se>, and many
contributors, see the THANKS file.

All rights reserved.

Permission to use, copy, modify, and distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright
notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF THIRD PARTY RIGHTS. IN
NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE
OR OTHER DEALINGS IN THE SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall not
be used in advertising or otherwise to promote the sale, use or other dealings
in this Software without prior written authorization of the copyright holder.
```

#### `third_party/curl/lib/inet_ntop.c:2-15`

```text
 * Copyright (C) 1996-2022  Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND INTERNET SOFTWARE CONSORTIUM
 * DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL
 * INTERNET SOFTWARE CONSORTIUM BE LIABLE FOR ANY SPECIAL, DIRECT,
 * INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING
 * FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
 * NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION
 * WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

#### `third_party/curl/lib/inet_pton.c:3-16`

```text
/* Copyright (c) Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND INTERNET SOFTWARE CONSORTIUM DISCLAIMS
 * ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL INTERNET SOFTWARE
 * CONSORTIUM BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
 * DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
 * PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
 * ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS
 * SOFTWARE.
```

#### `third_party/curl/lib/krb5.c:3-35`

```text
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 Kungliga Tekniska Högskolan
 * (Royal Institute of Technology, Stockholm, Sweden).
 * Copyright (C) Daniel Stenberg
 * All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the Institute nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INSTITUTE AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE INSTITUTE OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.  */
```

### cpp-httplib

- **Version:** 0.32.0 (tag `v0.32.0`, commit `c0adbb4b20f09cfca6fbf8468c91505df74894a4`)
- **Source:** https://github.com/yhirose/cpp-httplib
- **Licence:** `MIT`
- **In this repository:** `third_party/cpp-httplib`
- **Changed by pp:** yes: pp's fork, derived from cpp-httplib 0.32.0. It is split into source files, takes its settings from runtime config structs, and has opt-in server limits; `third_party/cpp-httplib/README.md` says what changed. It keeps cpp-httplib's API, its `httplib` namespace and its notice.

#### `third_party/cpp-httplib/LICENSE`

```text
The MIT License (MIT)

Copyright (c) 2017 yhirose

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Build and test only

Used only to build or test this repository; never in a consumer's binary or package.

### GoogleTest

- **Version:** 1.14.0
- **Source:** https://github.com/google/googletest
- **Licence:** `BSD-3-Clause`
- **In this repository:** `cmake/consumers/basic/CMakeLists.txt` (CI's consumer check: a project with its own googletest)
- **Changed by pp:** no

### zlib

- **Version:** 1.3.1
- **Source:** https://zlib.net (https://github.com/madler/zlib)
- **Licence:** `Zlib`
- **In this repository:** `cmake/consumers/basic/CMakeLists.txt` (CI's consumer check: a project with its own zlib)
- **Changed by pp:** no
