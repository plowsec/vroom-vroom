#!/usr/bin/env python3
"""Copy swtpm and the libraries it needs (all but macOS's own) into vroom.app.

Usage: bundle-swtpm.py SWTPM DEST LICENSES
  SWTPM     the real binary (Homebrew: $(realpath "$(brew --prefix swtpm)/bin/swtpm"))
  DEST      Contents/Helpers/swtpm: gets bin/swtpm and lib/*.dylib
  LICENSES  Contents/Resources/licenses: each formula's license files

References are rewritten to point inside DEST (binary: @executable_path/../lib,
libraries: @loader_path). Signatures break; scripts/app.sh signs afterwards.
The VMM's sandbox for swtpm lets it read DEST/bin and DEST/lib only.
"""

import os
import re
import shutil
import subprocess
import sys

SYSTEM = ("/usr/lib/", "/System/")
# LICENSE, COPYING..., or an SPDX-named text (glib: LGPL-2.1-or-later.txt).
LICENSE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|(L?GPL|MIT|BSD|Apache)-[\w.+-]*\.txt$)", re.I)


def refs(path):
    """The install names `path` links against (its own id excluded)."""
    out = subprocess.run(["otool", "-L", path], check=True, capture_output=True, text=True).stdout.splitlines()[1:]
    names = [line.strip().split(" (compatibility")[0] for line in out]
    own = subprocess.run(["otool", "-D", path], check=True, capture_output=True, text=True).stdout.splitlines()[1:]
    return [n for n in names if n not in own]


def formula_root(path):
    """/opt/homebrew/Cellar/<formula>/<version>, if `path` is in one."""
    parts = path.split("/")
    if "Cellar" in parts:
        i = parts.index("Cellar")
        if len(parts) > i + 2:
            return "/".join(parts[: i + 3]), parts[i + 1]
    return None, None


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    exe, dest, licenses = (os.path.realpath(a) if i == 0 else os.path.abspath(a) for i, a in enumerate(sys.argv[1:]))
    if os.path.exists(dest):
        sys.exit(f"{dest} exists (scripts/app.sh starts from an empty bundle)")
    libs = {}  # install name -> real file
    todo = [exe]
    seen = set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        for name in refs(f):
            if name.startswith(SYSTEM):
                continue
            if name.startswith("@"):
                sys.exit(f"{f}: {name}: relative install names aren't handled")
            real = os.path.realpath(name)
            if not os.path.isfile(real):
                sys.exit(f"{f}: {name}: not found")
            libs[name] = real
            todo.append(real)
    bases = {os.path.basename(n) for n in libs}
    if len(bases) != len(set(libs.values())):
        sys.exit(f"two libraries share a file name: {sorted(libs)}")

    os.makedirs(os.path.join(dest, "bin"))
    os.makedirs(os.path.join(dest, "lib"))
    os.makedirs(licenses, exist_ok=True)
    copies = {}  # real file -> its copy
    copies[exe] = os.path.join(dest, "bin", "swtpm")
    for name, real in libs.items():
        copies[real] = os.path.join(dest, "lib", os.path.basename(name))
    for real, copy in copies.items():
        shutil.copyfile(real, copy)
        os.chmod(copy, 0o755 if copy.endswith("/swtpm") else 0o644)

    for real, copy in copies.items():
        prefix = "@executable_path/../lib" if real == exe else "@loader_path"
        args = []
        for name in refs(real):
            if name in libs:
                args += ["-change", name, f"{prefix}/{os.path.basename(name)}"]
        if real != exe:
            args += ["-id", f"@rpath/{os.path.basename(copy)}"]
        if args:
            subprocess.run(["install_name_tool", *args, copy], check=True, capture_output=True)
        left = [n for n in refs(copy) if not n.startswith(SYSTEM) and not n.startswith("@")]
        if left:
            sys.exit(f"{copy}: still links {left}")

    done = set()
    for real in copies:
        root, formula = formula_root(real)
        if not root or formula in done:
            continue
        done.add(formula)
        found = [n for n in sorted(os.listdir(root)) if LICENSE.match(n) and os.path.isfile(os.path.join(root, n))]
        if not found:
            sys.exit(f"{formula}: no license file in {root}")
        for n in found:
            shutil.copyfile(os.path.join(root, n), os.path.join(licenses, f"{formula}-{n}"))
    print(f"{len(copies)} files, licenses of {', '.join(sorted(done))}")


if __name__ == "__main__":
    main()
