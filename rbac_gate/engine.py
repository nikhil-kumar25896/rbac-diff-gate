"""Compare named service accounts' access to a finite catalog of Kubernetes requests."""

import re
from typing import NamedTuple


class EvaluationError(ValueError):
    """An input cannot be evaluated within the supported RBAC model."""


RBAC_GROUP = "rbac.authorization.k8s.io"
VERSION = RBAC_GROUP + "/v1"
KINDS = ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding")
_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
_MAX_EXPANSIONS = 250_000


class Probe(NamedTuple):
    group: str
    resource: str
    verb: str
    risk: str
    namespaced: bool


def _catalog():
    write = ("create", "delete", "deletecollection", "patch", "update")
    groups = [
        ("", ["secrets"], ("get", "list", "watch"), "secret-read", True),
        ("", ["pods/exec"], ("create", "get"), "pod-exec", True),
        ("", ["pods", "replicationcontrollers"], write, "workload-write", True),
        ("apps", ["deployments", "daemonsets", "statefulsets", "replicasets"], write, "workload-write", True),
        ("batch", ["jobs", "cronjobs"], write, "workload-write", True),
        ("", ["pods/ephemeralcontainers", "replicationcontrollers/scale"], ("patch", "update"), "workload-write", True),
        ("apps", ["deployments/scale", "statefulsets/scale", "replicasets/scale"], ("patch", "update"), "workload-write", True),
        (RBAC_GROUP, ["roles"], write + ("bind", "escalate"), "rbac-change", True),
        (RBAC_GROUP, ["rolebindings"], write, "rbac-change", True),
        (RBAC_GROUP, ["clusterroles"], write + ("escalate",), "rbac-change", False),
        # Kubernetes checks bind against the target binding's namespace, even
        # when the referenced role is a ClusterRole.
        (RBAC_GROUP, ["clusterroles"], ("bind",), "rbac-change", True),
        (RBAC_GROUP, ["clusterrolebindings"], write, "rbac-change", False),
    ]
    return tuple(Probe(group, resource, verb, risk, scoped)
                 for group, resources, verbs, risk, scoped in groups
                 for resource in resources for verb in verbs)


CATALOG = _catalog()


class _Grant(NamedTuple):
    subject: str
    namespace: str
    probe: Probe
    name: str


class _Budget:
    def __init__(self):
        self.remaining = _MAX_EXPANSIONS

    def charge(self, count):
        self.remaining -= count
        if self.remaining < 0:
            raise EvaluationError("RBAC expansion limit exceeded; split the inventory into independent scopes")


def _mapping(obj, where, allowed):
    if not isinstance(obj, dict) or not obj.keys() <= allowed:
        raise EvaluationError(f"unsupported or invalid fields in {where}")


def _text(value):
    return isinstance(value, str) and value.isprintable() and bool(value.strip())


def _name(value, where):
    if not _text(value) or value in (".", "..") or "/" in value or "%" in value:
        raise EvaluationError(f"invalid {where}")
    return value


def _namespace(value):
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise EvaluationError("an explicit DNS-label namespace is required")
    return value


def _sequence(obj, key):
    value = obj.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise EvaluationError(f"{key} must be an array")
    return value


def _strings(rule, key):
    values = _sequence(rule, key)
    if (not values and key != "resourceNames") or any(
        not (_text(value) or (key == "apiGroups" and value == "")) for value in values
    ):
        raise EvaluationError(f"invalid or missing {key} in RBAC rule")
    return set(values)


def _permissions(rules, budget):
    permissions = set()
    for rule in rules:
        _mapping(rule, "policy rule (resource rules only)", {"apiGroups", "resources", "verbs", "resourceNames"})
        groups = _strings(rule, "apiGroups")
        resources = _strings(rule, "resources")
        verbs = _strings(rule, "verbs")
        names = _strings(rule, "resourceNames")
        if "*" in names:
            raise EvaluationError("literal '*' resourceNames entries are unsupported")
        for name in names:
            _name(name, "resourceName")
        budget.charge(len(CATALOG))
        for probe in CATALOG:
            if "*" not in groups and probe.group not in groups:
                continue
            if "*" not in verbs and probe.verb not in verbs:
                continue
            subresource = probe.resource.partition("/")[2]
            if "*" not in resources and probe.resource not in resources and (
                not subresource or "*/" + subresource not in resources
            ):
                continue
            # Top-level creates and collection deletions have no object name
            # during authorization. Named create rules can apply to subresources.
            if names and (probe.verb == "deletecollection" or (probe.verb == "create" and not subresource)):
                continue
            resource_names = names or {"*"}
            budget.charge(len(resource_names))
            permissions.update((probe, name) for name in resource_names)
    return permissions


def _identity(obj):
    if not isinstance(obj, dict) or obj.get("apiVersion") != VERSION or obj.get("kind") not in KINDS:
        raise EvaluationError("expected a supported rbac.authorization.k8s.io/v1 resource")
    kind = obj["kind"]
    role = kind in ("Role", "ClusterRole")
    extra_fields = {"rules"} if role else {"roleRef", "subjects"}
    if "aggregationRule" in obj:
        raise EvaluationError("aggregated ClusterRoles are unsupported")
    _mapping(obj, kind, {"apiVersion", "kind", "metadata"} | extra_fields)
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        raise EvaluationError("metadata is required")
    name = _name(meta.get("name"), "metadata.name")
    if kind in ("Role", "RoleBinding"):
        namespace = _namespace(meta.get("namespace"))
    else:
        if meta.get("namespace", "") != "":
            raise EvaluationError("cluster-scoped RBAC objects must omit metadata.namespace")
        namespace = "*"
    return kind, namespace, name


def _subject(raw, binding_namespace):
    _mapping(raw, "binding subject", {"apiGroup", "kind", "name", "namespace"})
    if raw.get("kind") != "ServiceAccount" or raw.get("apiGroup", "") != "":
        raise EvaluationError("only core ServiceAccount subjects are supported")
    name = raw.get("name")
    if not isinstance(name, str) or len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        raise EvaluationError("invalid ServiceAccount name")
    ns = raw.get("namespace", "")
    if ns == "":
        ns = binding_namespace
    return f"system:serviceaccount:{_namespace(ns)}:{name}"


def _reference(kind, namespace, name):
    return f"{kind}/{name}" if namespace == "*" else f"{kind}/{namespace}/{name}"


def _effective(objects):
    if not isinstance(objects, list):
        raise EvaluationError("inventory must be a list of RBAC objects")
    budget = _Budget()
    roles = {}
    bindings = []
    seen = set()
    for obj in objects:
        identity = _identity(obj)
        if identity in seen:
            raise EvaluationError(f"duplicate RBAC object: {'/'.join(identity)}")
        seen.add(identity)
        if identity[0] in ("Role", "ClusterRole"):
            roles[identity] = _permissions(_sequence(obj, "rules"), budget)
        else:
            bindings.append((identity, obj))

    grants = {}
    for (kind, scope, name), obj in bindings:
        ref = obj.get("roleRef")
        _mapping(ref, "roleRef", {"apiGroup", "kind", "name"})
        if ref.get("apiGroup", "") not in ("", RBAC_GROUP) or ref.get("kind") not in ("Role", "ClusterRole"):
            raise EvaluationError("invalid binding roleRef")
        if kind == "ClusterRoleBinding" and ref["kind"] != "ClusterRole":
            raise EvaluationError("a ClusterRoleBinding must reference a ClusterRole")
        key = (ref["kind"], "*" if ref["kind"] == "ClusterRole" else scope, _name(ref.get("name"), "roleRef.name"))
        if key not in roles:
            raise EvaluationError(f"{kind}/{name} has an unresolved roleRef: {'/'.join(key)}")
        subjects = {_subject(raw, scope) for raw in _sequence(obj, "subjects")}
        budget.charge(len(subjects) * len(roles[key]))
        path = f"{_reference(kind, scope, name)} -> {_reference(*key)}"
        for subject in subjects:
            for probe, resource_name in roles[key]:
                if probe.namespaced or scope == "*":
                    grant = _Grant(subject, scope, probe, resource_name)
                    grants.setdefault(grant, set()).add(path)
    return grants


def _covering(grant):
    for namespace in {grant.namespace, "*"}:
        for name in {grant.name, "*"}:
            yield _Grant(grant.subject, namespace, grant.probe, name)


def evaluate(before: list, after: list) -> list:
    """Report added access. A wildcard in a result denotes a broadened scope."""
    try:
        previous = _effective(before)
    except EvaluationError as exc:
        raise EvaluationError(f"base snapshot: {exc}") from None
    try:
        proposed = _effective(after)
    except EvaluationError as exc:
        raise EvaluationError(f"proposed snapshot: {exc}") from None
    findings = []
    for grant in sorted(proposed):
        covers = tuple(_covering(grant))
        if any(prior in previous for prior in covers):
            continue
        if any(other != grant and other in proposed for other in covers):
            continue
        findings.append({
            "subject": grant.subject, "namespace": grant.namespace, "apiGroup": grant.probe.group,
            "resource": grant.probe.resource, "verb": grant.probe.verb, "resourceName": grant.name,
            "risk": grant.probe.risk, "via": sorted(proposed[grant]),
        })
    return findings
