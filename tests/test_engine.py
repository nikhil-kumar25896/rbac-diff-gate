import copy
import unittest
from unittest.mock import patch

from rbac_gate.engine import EvaluationError, RBAC_GROUP, VERSION, evaluate


def rule(resource="secrets", verbs=("get",), group="", names=()):
    result = {"resources": [resource], "apiGroups": [group], "verbs": list(verbs)}
    if names:
        result["resourceNames"] = list(names)
    return result


def obj(kind, name, ns=None, **fields):
    meta = {"name": name}
    if ns is not None:
        meta["namespace"] = ns
    return {"apiVersion": VERSION, "kind": kind, "metadata": meta, **fields}


def role(rules, ns="shop", name="reader"):
    return obj("Role" if ns else "ClusterRole", name, ns, rules=rules)


def binding(ns="shop", roletype="Role", ref="reader", name="staff", subject="bot", subject_ns="shop"):
    sa = {"kind": "ServiceAccount", "name": subject}
    if subject_ns is not None:
        sa["namespace"] = subject_ns
    return obj("RoleBinding" if ns else "ClusterRoleBinding", name, ns,
               subjects=[sa], roleRef={"apiGroup": RBAC_GROUP, "kind": roletype, "name": ref})


def pair(rules):
    return [role(rules), binding()]


class EngineTests(unittest.TestCase):
    def test_new_binding_to_existing_role_and_referenced_role_edit(self):
        reader = role([rule("pods")])
        bound = binding()
        self.assertEqual(evaluate([reader], [bound, reader]), [])
        proposed = role([rule("pods"), rule(names=["credentials"])])
        self.assertEqual(evaluate([reader, bound], [proposed, bound]), [{
            "subject": "system:serviceaccount:shop:bot", "namespace": "shop",
            "apiGroup": "", "resource": "secrets", "verb": "get", "resourceName": "credentials",
            "risk": "secret-read", "via": ["RoleBinding/shop/staff -> Role/shop/reader"],
        }])
        self.assertEqual(evaluate([proposed], [proposed, bound])[0]["verb"], "get")

    def test_unchanged_permissions_from_different_bindings_or_roles_are_quiet(self):
        before = pair([rule()])
        after = [role([rule()], name="other"), binding(name="renamed", ref="other")]
        self.assertEqual(evaluate(before, after), [])
        self.assertEqual(evaluate(before, [before[0]]), [])

    def test_multiple_sources_and_sorting(self):
        pair1 = pair([rule(verbs=("watch", "list"))])
        grouped = [pair1[1], binding(name="another"), pair1[0]]
        output = evaluate([], grouped)
        self.assertEqual(output, evaluate([], list(reversed(grouped))))
        self.assertEqual([record["verb"] for record in output], ["list", "watch"])
        self.assertEqual(output[0]["via"], [
            "RoleBinding/shop/another -> Role/shop/reader", "RoleBinding/shop/staff -> Role/shop/reader",
        ])

    def test_resource_name_widening_and_narrowing(self):
        narrow, broad = pair([rule(names=["left"])]), pair([rule()])
        self.assertEqual([r["resourceName"] for r in evaluate(narrow, broad)], ["*"])
        self.assertEqual(evaluate(broad, narrow), [])
        self.assertEqual([r["resourceName"] for r in evaluate(narrow, pair([rule(names=["left", "right"])]))], ["right"])

    def test_new_subject_and_cross_namespace_are_separate(self):
        reader = role([rule()])
        old = [reader, binding()]
        new = [reader, binding(subject_ns="team")]
        self.assertEqual(evaluate(old, new)[0]["subject"], "system:serviceaccount:team:bot")
        self.assertEqual(evaluate(old, [reader, binding(subject_ns=None)]), [])
        different_role = role([rule()], ns="other")
        record, = evaluate(old, [*old, different_role, binding(ns="other")])
        self.assertEqual((record["namespace"], record["subject"]), ("other", "system:serviceaccount:shop:bot"))

    def test_cluster_binding_expansion(self):
        shared = role([rule()], ns=None)
        namespace_binding = binding(roletype="ClusterRole")
        cluster_binding = binding(ns=None, roletype="ClusterRole")
        narrow = [shared, namespace_binding]
        wide = [shared, namespace_binding, cluster_binding]
        record, = evaluate(narrow, wide)
        self.assertEqual(record["namespace"], "*")
        self.assertEqual(record["via"], ["ClusterRoleBinding/staff -> ClusterRole/reader"])
        self.assertEqual(evaluate(wide, narrow), [])

    def test_crossing_scope_wildcards_preserve_additions(self):
        named = role([rule(names=["cert"])], ns=None, name="one")
        broad = role([rule()], ns=None, name="all")
        old = [named, broad, binding(ns=None, roletype="ClusterRole", ref="one")]
        new = [*old, binding(ns="shop", roletype="ClusterRole", ref="all")]
        result, = evaluate(old, new)
        self.assertEqual((result["namespace"], result["resourceName"]), ("shop", "*"))

    def test_namespaced_binding_skips_cluster_scoped_requests(self):
        clusterrole = role([rule("clusterroles", ("escalate",), RBAC_GROUP), rule("roles", ("bind",), RBAC_GROUP)], ns=None)
        findings = evaluate([], [clusterrole, binding(roletype="ClusterRole")])
        self.assertEqual([(r["resource"], r["verb"]) for r in findings], [("roles", "bind")])
        findings = evaluate([], [clusterrole, binding(ns=None, roletype="ClusterRole")])
        self.assertEqual({(r["resource"], r["verb"]) for r in findings}, {("roles", "bind"), ("clusterroles", "escalate")})

    def test_named_top_level_create_and_deletecollection_have_no_effect(self):
        findings = evaluate([], pair([rule("pods", ("create", "patch", "deletecollection"), names=["api"]),
                                      rule("pods/exec", ("create",), names=["api"])]))
        self.assertEqual({(r["resource"], r["verb"]) for r in findings}, {("pods", "patch"), ("pods/exec", "create")})

    def test_can_delegate_binding_a_clusterrole_within_one_namespace(self):
        delegated = rule("clusterroles", ("bind", "escalate", "patch"), RBAC_GROUP, names=["observer"])
        finding, = evaluate([], pair([delegated]))
        self.assertEqual((finding["namespace"], finding["resource"], finding["resourceName"], finding["verb"]),
                         ("shop", "clusterroles", "observer", "bind"))

    def test_list_and_watch_with_names_are_scoped(self):
        findings = evaluate([], pair([rule(verbs=("list", "watch"), names=["item"])]))
        self.assertEqual({(r["verb"], r["resourceName"]) for r in findings}, {("list", "item"), ("watch", "item")})

    def test_subresource_wildcards_match_kubernetes_semantics(self):
        findings = evaluate([], pair([rule("*/exec", ("*",), "*")]))
        self.assertEqual({(r["resource"], r["verb"]) for r in findings}, {("pods/exec", "get"), ("pods/exec", "create")})
        self.assertEqual(evaluate([], pair([rule("pods/*", ("get",))])), [])
        updated = evaluate(pair([rule("pods", ("create",))]), pair([rule("*", ("*",), "*")]))
        self.assertNotIn(("pods", "create"), {(r["resource"], r["verb"]) for r in updated})
        self.assertEqual({r["risk"] for r in updated}, {"rbac-change", "pod-exec", "workload-write", "secret-read"})

    def test_unresolved_missing_duplicate_or_invalid_references_fail_closed(self):
        invalid = [
            [binding()], [role([rule()]), role([rule()])],
            [role([rule()]), binding(ns=None)], [role([rule()]), dict(binding(), roleRef={})],
            [role([rule()]), binding(roletype="ClusterRole")],
            [role([rule()]), obj("RoleBinding", "x", subjects=[], roleRef={"kind": "Role", "name": "reader"})],
            [role([rule()], ns=None), binding(ns=None, roletype="ClusterRole", subject_ns=None)],
            [dict(role([rule()]), apiVersion="rbac.authorization.k8s.io/v1alpha1")],
        ]
        for objects in invalid:
            with self.subTest(objects=objects), self.assertRaises(EvaluationError):
                evaluate([], objects)

    def test_unsupported_constructs_and_malformed_types_fail_closed_in_both_snapshots(self):
        cases = [
            [dict(role([], ns=None), aggregationRule={"clusterRoleSelectors": []})],
            [role([{"nonResourceURLs": ["/healthz"], "verbs": ["get"]}], ns=None)],
            [role([dict(rule(), resourceNames=["*"])])], [role([dict(rule(), resources="secrets")])],
            [role([dict(rule(), futureField=True)])], [role([rule(names=["a/b"])])],
            [role([{}])], [role([[rule()]])],
            [role([]), dict(binding(), subjects=[{"kind": "Group", "name": "people"}])],
            [role([]), dict(binding(), subjects=[{"kind": "ServiceAccount", "name": "bot", "namespace": False}])],
            [dict(role([]), metadata={"namespace": "shop", "name": ["bad"]})],
        ]
        for objects in cases:
            for before, after in ((objects, []), ([], objects)):
                with self.subTest(objects=objects), self.assertRaises(EvaluationError):
                    evaluate(before, after)

    def test_unbound_role_and_empty_bindings(self):
        empty_binding = dict(binding(), subjects=[])
        objects = [role([rule()]), empty_binding]
        self.assertEqual(evaluate([], objects), [])
        copy_without_ref_group = copy.deepcopy(pair([rule()]))
        del copy_without_ref_group[1]["roleRef"]["apiGroup"]
        self.assertEqual(evaluate(pair([rule()]), copy_without_ref_group), [])
        self.assertEqual(evaluate([], [role(None), dict(binding(), subjects=None)]), [])
        self.assertEqual(evaluate(pair([rule()]), pair([dict(rule(), resourceNames=None)])), [])

    def test_permission_expansion_is_bounded(self):
        with patch("rbac_gate.engine._MAX_EXPANSIONS", 3), self.assertRaises(EvaluationError):
            evaluate([], pair([rule("*", ("*",), "*")]))
