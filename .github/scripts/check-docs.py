"""Check local Markdown references and the documented object layout on Linux."""
import re
import subprocess
from pathlib import Path

files = subprocess.check_output(["git", "ls-files", "*.md"], text=True).splitlines()
errors = []
for name in files:
    page = Path(name)
    for target in re.findall(r"\]\(([^ )]+)", page.read_text()):
        if "://" in target:
            continue
        path, _, fragment = target.partition("#")
        dest = page.parent / path if path else page
        if not dest.exists():
            errors.append(f"{name}: missing {target}")
        elif fragment and dest.suffix == ".md":
            headings = re.findall(r"^#+ (.+)$", dest.read_text(), re.M)
            anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
            if fragment not in anchors:
                errors.append(f"{name}: missing heading {target}")

root = Path("internal/bpfgen")
objects = list(root.glob("*.o"))
expected = {f"map_count_bpf{endian}.o" for endian in ("eb", "el")}
for section in (".BTF", ".BTF.ext"):
    actual = {obj.name for obj in objects if section in subprocess.check_output(
        ["readelf", "-SW", obj], text=True).split()}
    if actual != expected:
        errors.append(f"docs/platforms.md: unexpected {section} layout: {sorted(actual ^ expected)}")

if errors:
    raise SystemExit("\n".join(errors))
print(f"Checked {len(files)} documents and {len(objects)} ELF objects")
