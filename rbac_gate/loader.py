"""Load rendered Kubernetes objects without resolving templates or external files."""

import json
import os
import stat
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None


RBAC_GROUP = "rbac.authorization.k8s.io"
RBAC_API = RBAC_GROUP + "/v1"
RBAC_KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
SUFFIXES = {".json", ".yaml", ".yml"}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_FILES = 1024
MAX_ENTRIES = 16384
MAX_DEPTH = 64
MAX_NODES = 100000


class InputError(ValueError):
    """The snapshot cannot be analyzed reliably."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate mapping key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise InputError("invalid JSON number")


def _bounded_int(value):
    if len(value) > 128:
        raise InputError("integer exceeds size limit")
    return int(value)


def _check_json_tree(document):
    remaining = MAX_NODES
    stack = [(document, 1)]
    while stack:
        value, depth = stack.pop()
        remaining -= 1
        if remaining < 0 or depth > MAX_DEPTH:
            raise InputError("document structure exceeds limit")
        if isinstance(value, dict):
            stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


if yaml is not None:
    class _ManifestLoader(yaml.SafeLoader):
        # Kubernetes wire objects carry timestamp strings.
        yaml_implicit_resolvers = {
            key: [entry for entry in entries if entry[0] != "tag:yaml.org,2002:timestamp"]
            for key, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
        }

        def __init__(self, stream):
            super().__init__(stream)
            self.depth = 0
            self.nodes = 0

        def compose_node(self, parent, index):
            self.depth += 1
            self.nodes += 1
            if self.depth > MAX_DEPTH or self.nodes > MAX_NODES:
                raise InputError("document structure exceeds limit")
            if self.check_event(yaml.AliasEvent):
                raise InputError("YAML aliases are unsupported")
            if getattr(self.peek_event(), "tag", None) not in (None, "tag:yaml.org,2002:str"):
                raise InputError("explicit YAML tags other than strings are unsupported")
            try:
                node = super().compose_node(parent, index)
            finally:
                self.depth -= 1
            if node.tag in ("tag:yaml.org,2002:int", "tag:yaml.org,2002:float") and len(node.value) > 128:
                raise InputError("numeric scalar exceeds size limit")
            return node

        def construct_mapping(self, node, deep=False):
            keys = set()
            for key, _ in node.value:
                if key.tag != "tag:yaml.org,2002:str":
                    raise InputError("mapping keys must be strings")
                if key.value in keys:
                    raise InputError("duplicate mapping key")
                keys.add(key.value)
            return super().construct_mapping(node, deep)


def _documents(text, suffix):
    if suffix == ".json":
        document = json.loads(text, object_pairs_hook=_unique_pairs, parse_int=_bounded_int,
                              parse_constant=_invalid_constant)
        _check_json_tree(document)
        yield document
        return
    if yaml is None:
        raise InputError("YAML input requires PyYAML; install requirements.txt or use JSON")
    parser = _ManifestLoader(text)
    try:
        while parser.check_data():
            node = parser.get_node()
            if isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:null" and node.value == "":
                continue  # Empty documents between YAML separators.
            yield parser.construct_document(node)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        detail = f" on line {mark.line + 1}" if mark is not None else ""
        raise InputError("invalid YAML" + detail) from None
    finally:
        parser.dispose()


def _collect(doc, result):
    if not isinstance(doc, dict):
        raise InputError("expected a rendered Kubernetes object")
    kind = doc.get("kind")
    api = doc.get("apiVersion")
    if not isinstance(kind, str) or not kind or not isinstance(api, str) or not api:
        raise InputError("object requires kind and apiVersion")
    group = api.partition("/")[0]
    item_kind = kind[:-4] if kind.endswith("List") else None
    is_rbac = kind in RBAC_KINDS or item_kind in RBAC_KINDS or group == RBAC_GROUP
    if is_rbac and (api != RBAC_API or (kind not in RBAC_KINDS and item_kind not in RBAC_KINDS)):
        raise InputError("unsupported RBAC kind or apiVersion")
    if kind == "Kustomization":
        raise InputError("render the Kustomization before comparing snapshots")
    if kind == "List" or item_kind:
        if kind == "List" and api != "v1":
            raise InputError("unsupported List apiVersion")
        if item_kind and item_kind.endswith("List"):
            raise InputError("unsupported nested typed List kind")
        items = doc.get("items")
        if not isinstance(items, list):
            raise InputError("Kubernetes List requires an items array")
        for item in items:
            if item_kind:
                if (not isinstance(item, dict) or item.get("kind", item_kind) != item_kind
                        or item.get("apiVersion", api) != api):
                    raise InputError("typed List contains a mismatching item")
                item = dict(item, kind=item_kind, apiVersion=api)
            _collect(item, result)
    elif is_rbac:
        result.append(doc)


def _manifest_paths(root):
    if root.is_symlink():
        raise InputError("snapshot path is a symbolic link")
    if root.is_file():
        if root.suffix.lower() not in SUFFIXES:
            raise InputError("snapshot file requires .json, .yaml or .yml")
        yield root, root.name
        return
    if not root.is_dir():
        raise InputError("snapshot path must be an existing file or directory")
    directories = [root]
    entries = 0
    while directories:
        directory = directories.pop()
        children = []
        with os.scandir(directory) as scanner:
            for entry in scanner:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise InputError("snapshot directory entry limit exceeded")
                children.append(Path(entry.path))
        for child in sorted(children):
            label = child.relative_to(root).as_posix()
            mode = child.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise InputError(f"{ascii(label)}: symbolic links are unsupported")
            if stat.S_ISDIR(mode):
                directories.append(child)
            elif child.suffix.lower() in SUFFIXES:
                if not stat.S_ISREG(mode):
                    raise InputError(f"{ascii(label)}: expected a regular file")
                yield child, label


def load_snapshot(path: Path) -> list[dict]:
    """Return RBAC documents from a file or a directory of rendered manifests."""
    result = []
    identities = set()
    total_bytes = 0
    try:
        for index, (file, label) in enumerate(_manifest_paths(Path(path)), start=1):
            try:
                if index > MAX_FILES:
                    raise InputError("snapshot file limit exceeded")
                with file.open("rb") as stream:
                    raw = stream.read(MAX_FILE_BYTES + 1)
                total_bytes += len(raw)
                if len(raw) > MAX_FILE_BYTES or total_bytes > MAX_SNAPSHOT_BYTES:
                    raise InputError("snapshot byte limit exceeded")
                start = len(result)
                for document in _documents(raw.decode("utf-8-sig"), file.suffix.lower()):
                    _collect(document, result)
                for obj in result[start:]:
                    meta = obj.get("metadata")
                    if not isinstance(meta, dict) or not isinstance(meta.get("name"), str) or not meta["name"]:
                        raise InputError("RBAC object requires metadata.name")
                    namespace = meta.get("namespace", "")
                    if not isinstance(namespace, str):
                        raise InputError("metadata.namespace must be a string")
                    key = (obj["kind"], namespace, meta["name"])
                    if key in identities:
                        raise InputError("duplicate RBAC object identity")
                    identities.add(key)
            except InputError as exc:
                raise InputError(f"{ascii(label)}: {exc}") from None
            except (ValueError, RecursionError, OverflowError):
                raise InputError(f"{ascii(label)}: invalid or excessively nested document") from None
            except OSError:
                raise InputError(f"{ascii(label)}: cannot read file") from None
    except OSError:
        raise InputError("cannot traverse snapshot") from None
    return result
