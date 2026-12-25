#!/usr/bin/env python3
"""Module include edges for src/core (cpp-source-layout CS001, CS003).

A module may include itself and the modules below it. people/types includes only
types/ headers, the directory's words (directory/) and the libraries' vocabulary. Nothing outside a module's hub/
includes that hub/. A module's internal/ headers are its own: no other module includes them
(consumers see the same "internal/" in the path). The allowlist only shrinks.

Identity (pp_core_identity, src/core/people/Identity.cmake; DG008) includes only its own files, the card
(people/card/) and its floor: pp-cpp-common, pp-cpp-crypto, core's types/, base/, error/ and crypto/. No mesh
include and no `mesh::` name in its files (a name can arrive through a header that is allowed).

The people directory's contract (directory/) and people/ name nothing of the mesh: no mesh include and no `mesh::`
name in their sources and tests (DG008 for the directory, DG010 for people/: path and relay choice are the mesh's).

  python3 scripts/check/check_module_deps.py
  python3 scripts/check/check_module_deps.py --list
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "core"

# Later modules may include earlier ones. product sits beside people (CS004).
ORDER = (
    "types",
    "base",
    "error",
    "sockets",
    "diagnostics",
    "runtime",
    "tls",
    "crypto",
    "directory",
    "people",
    "payment",
    "product",
    "net",
)
RANK = {name: index for index, name in enumerate(ORDER)}
# product may not include people or payment, and they may not include product.
BESIDE = {("people", "product"), ("product", "people"), ("payment", "product"), ("product", "payment")}

# Identity's files: its library's sources (Identity.cmake) and the headers that have no source.
IDENTITY_CMAKE = SRC / "people" / "Identity.cmake"
IDENTITY_HEADER_ONLY = ("types/ILocalAccount", "types/IAccountSigningAccess", "types/IdentityTypes")
IDENTITY_FLOOR = ("common/", "crypto/", "core/types/", "core/base/", "core/error/", "core/crypto/", "core/people/card/")
MESH_NAME = re.compile(r"\bmesh::")

INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"')
SOURCE = {".h", ".hpp", ".cpp", ".cc", ".mm"}


def module_of(rel: str) -> str | None:
    head = rel.split("/", 1)[0]
    return head if head in RANK else None


def identity_files() -> list[Path]:
    stems = re.findall(r"\$\{_pp_identity_dir\}/([\w/]+)\.cpp", IDENTITY_CMAKE.read_text())
    stems += IDENTITY_HEADER_ONLY
    people = SRC / "people"
    return [path for stem in stems for path in (people / f"{stem}.h", people / f"{stem}.cpp") if path.exists()]


def identity_leaks() -> list[str]:
    files = identity_files()
    own = {f"core/{path.relative_to(SRC).with_suffix('.h').as_posix()}" for path in files}
    leaks: list[str] = []
    for path in files:
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            where = f"{path.relative_to(ROOT).as_posix()}:{number}"
            match = INCLUDE.match(line)
            if match:
                include = match.group(1)
                if include not in own and not include.startswith(IDENTITY_FLOOR):
                    leaks.append(f"{where}: {include}")
            elif MESH_NAME.search(line.split("//", 1)[0]):
                leaks.append(f"{where}: a mesh:: name")
    return leaks


# The people directory's contract names nothing of the mesh since v8.0.0 (DG008), and people/ nothing since v9.0.0
# (DG010): no mesh include, no mesh:: name, in their sources and tests.
NO_MESH = (SRC / "directory", SRC / "people")


def no_mesh_leaks() -> list[str]:
    leaks: list[str] = []
    for path in sorted(p for folder in NO_MESH for p in folder.rglob("*")):
        if path.suffix not in SOURCE:
            continue
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            where = f"{path.relative_to(ROOT).as_posix()}:{number}"
            match = INCLUDE.match(line)
            if match and match.group(1).startswith("mesh/"):
                leaks.append(f"{where}: {match.group(1)}")
            elif not match and MESH_NAME.search(line.split("//", 1)[0]):
                leaks.append(f"{where}: a mesh:: name")
    return leaks


def main() -> int:
    edges: dict[tuple[str, str], list[str]] = {}
    types_leaks: list[str] = []
    hub_leaks: list[str] = []
    internal_leaks: list[str] = []
    for path in sorted(SRC.rglob("*")):
        if path.suffix not in SOURCE:
            continue
        rel = path.relative_to(SRC).as_posix()
        source = module_of(rel)
        if source is None:
            continue
        in_types = "/types/" in f"/{rel}" or rel.startswith(f"{source}/types/")
        in_hub = "/hub/" in f"/{rel}"
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            match = INCLUDE.match(line)
            if not match:
                continue
            include = match.group(1)
            if include.startswith("core/"):
                target = module_of(include[len("core/") :])
                where = f"{path.relative_to(ROOT).as_posix()}:{number}: {include}"
                if target and target != source:
                    edges.setdefault((source, target), []).append(where)
                # SecretText is the value that cannot be logged (CS004 puts Secret in base/).
                # LocalIdentity embeds it, and net reads that header without the people library.
                secret_in_identity = (
                    include == "core/base/Secret.h" and rel == "people/types/IdentityTypes.h"
                )
                if (
                    in_types
                    and "/tests/" not in rel
                    and target
                    and target not in ("types", "directory")
                    and not secret_in_identity
                    and not (source != "types" and include.startswith(f"core/{source}/types/"))
                ):
                    types_leaks.append(where)
                if "/hub/" in include and not in_hub:
                    hub_leaks.append(where)
                if "/internal/" in include and target != source:
                    internal_leaks.append(where)
    if "--list" in sys.argv:
        for (source, target), sites in sorted(edges.items()):
            print(f"{source} -> {target} {len(sites)}")
        return 0

    failed = False
    for (source, target), sites in sorted(edges.items()):
        if (source, target) in BESIDE or RANK[target] >= RANK[source]:
            failed = True
            print(f"FAIL: {source} -> {target} ({len(sites)} includes); a module includes only what is below it:")
            for site in sites:
                print(f"  {site}")
    for site in types_leaks:
        failed = True
        print(f"FAIL: types/ includes an implementation header: {site}")
    for site in hub_leaks:
        failed = True
        print(f"FAIL: hub/ included from outside hub/: {site}")
    for site in internal_leaks:
        failed = True
        print(f"FAIL: another module's internal/ header: {site}")
    for site in identity_leaks():
        failed = True
        print(f"FAIL: identity reaches past its floor: {site}")
    for site in no_mesh_leaks():
        failed = True
        print(f"FAIL: the mesh named where it is not a word (directory/, people/): {site}")
    if failed:
        return 1
    print(
        f"module deps: ok ({sum(len(v) for v in edges.values())} cross-module includes,"
        f" identity's {len(identity_files())} files on their floor, directory/ and people/ name no mesh)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
