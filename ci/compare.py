"""Run from the trusted base checkout with the PR merge checkout as the argument."""

from pathlib import Path
import subprocess
import sys
import tempfile

from rbac_gate.loader import MAX_ENTRIES, MAX_FILE_BYTES, MAX_FILES, MAX_SNAPSHOT_BYTES, SUFFIXES


MANIFEST_DIR = Path("policy/rbac")
MAX_TREE_BYTES = 8 * 1024 * 1024


def git(repo, *arguments, limit=MAX_TREE_BYTES):
    with subprocess.Popen(["git", "-C", str(repo), *arguments], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        contents = process.stdout.read(limit + 1)
        if len(contents) > limit:
            process.kill()
            raise ValueError("Git snapshot size limit exceeded")
        if process.wait():
            raise ValueError("could not read the expected Git snapshot")
        return contents


def export_snapshot(repo, destination, revision="HEAD"):
    """Export regular tracked manifest blobs without working-tree filters or links."""
    destination.mkdir()
    prefix = Path()
    for component in MANIFEST_DIR.parts:
        prefix /= component
        entry = git(repo, "ls-tree", "-z", revision, "--", prefix.as_posix())
        if not entry:
            return False
        if not entry.startswith(b"040000 tree "):
            raise ValueError("expected each component of policy/rbac to be a tracked directory")

    tree = git(repo, "ls-tree", "-rzlt", f"{revision}:{MANIFEST_DIR.as_posix()}")
    entries = tree.split(b"\0")[:-1]
    if len(entries) > MAX_ENTRIES:
        raise ValueError("snapshot directory entry limit exceeded")
    total_bytes = 0
    files = 0
    for entry in entries:
        metadata, filename = entry.split(b"\t", 1)
        mode, kind, oid, size = metadata.split()
        if kind == b"tree" and mode == b"040000":
            continue
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("policy/rbac contains a symbolic link or submodule")
        relative = Path(filename.decode("utf-8"))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("invalid tracked path")
        if relative.suffix.lower() not in SUFFIXES:
            continue
        files += 1
        total_bytes += int(size)
        if files > MAX_FILES or int(size) > MAX_FILE_BYTES or total_bytes > MAX_SNAPSHOT_BYTES:
            raise ValueError("tracked manifest count or byte limit exceeded")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git(repo, "cat-file", "blob", oid.decode("ascii"), limit=int(size)))
    return True


def compare(base, candidate):
    if git(base, "rev-parse", "HEAD") != git(candidate, "rev-parse", "HEAD^1"):
        raise ValueError("expected the checked-out base to be the first parent of the PR merge")
    with tempfile.TemporaryDirectory() as directory:
        before, after = Path(directory) / "before", Path(directory) / "after"
        base_present = export_snapshot(base, before)
        candidate_present = export_snapshot(candidate, after)
        if not (base_present or candidate_present):
            raise ValueError("policy/rbac is absent from both revisions")
        return subprocess.run([sys.executable, "-m", "rbac_gate", str(before), str(after),
                               "--format", "text"], cwd=base).returncode


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m ci.compare CANDIDATE_CHECKOUT")
    try:
        sys.exit(compare(Path.cwd(), Path(sys.argv[1])))
    except (OSError, ValueError) as exc:
        print(f"RBAC snapshot error: {ascii(str(exc))}", file=sys.stderr)
        sys.exit(2)
