# Kubernetes RBAC Diff Gate

A pull-request check for DevSecOps teams that manage Kubernetes permissions in Git. It answers a reviewer’s question: **which service account gains which sensitive permission if this change merges?** It compares two complete sets of rendered manifests and traces new access back to the RoleBinding or ClusterRoleBinding that grants it. It runs offline and needs no cluster credentials.

## Try a binding-only change

From the repository root, run this with Python 3.9 or newer. The example uses JSON and needs no additional packages.

```sh
python3 -m rbac_gate policy/rbac examples/after-risky
```

```text
BLOCK  1 new sensitive grant
  secret-read  system:serviceaccount:checkout:checkout-reporter
    list core/secrets  scope=checkout  resourceName=*
    via RoleBinding/checkout/secret-readers -> Role/checkout/secret-inventory
```

The example adds the reporter to an existing RoleBinding. Both revisions contain **identical Role rules**. A reviewer can see that the reporter would gain access to every Secret in the checkout namespace, because listing Secrets can return their contents. The existing inventory account already had this access and generates no new finding. [Kubernetes RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets)

Try the second proposed change. It lets the reporter read Events, so the sensitive-permission check passes.

```sh
python3 -m rbac_gate policy/rbac examples/after-safe
```

## Review your own manifests

Pass a file or a directory for each revision. Include every referenced Role and ClusterRole on both sides. If you deploy Helm or Kustomize output, supply the same rendered manifests your deployment pipeline consumes, including explicit namespaces. The CLI recursively reads JSON and YAML. To enable YAML, install the pinned parser in a virtual environment.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m rbac_gate policy/rbac examples/after-risky --format json
```

| Exit | Decision | Meaning |
| --- | --- | --- |
| 0 | Pass | No account gained access to a request in the catalog. Existing grants and removed permissions produce no findings. |
| 1 | Block | At least one service account gained a cataloged permission. Each finding names the grant and its source. |
| 2 | Error | The comparison is incomplete. The diagnostic identifies the snapshot or Git input that needs attention. |

### What the gate checks

| Category | Requests compared |
| --- | --- |
| Secret reads | Get, list or watch core Secrets |
| Pod exec | Get or create the Pod exec subresource |
| Workload modification | Create, patch, update or delete common Pod and workload-controller resources, including collection deletes. Also covers selected scale and ephemeral-container updates. |
| RBAC changes | Write Roles, ClusterRoles or their bindings, and gain the special bind or escalate verbs on roles |

The evaluator compares each API group, resource, verb, namespace and resource-name restriction for each bound service account. A grant that expands from one named Secret to all Secrets produces a finding. Renaming a binding while preserving the same permission does not. The reported scope is the scope of the grant. For example, a new cluster-wide grant is reported with `scope=*`, even if the account already held that permission in one namespace. [Exact request catalog and comparison logic](rbac_gate/engine.py)

### Scope of a decision

The tool evaluates explicit ServiceAccount subjects in `rbac.authorization.k8s.io/v1` Roles, ClusterRoles, RoleBindings and ClusterRoleBindings. Application workloads can share the snapshot. Unresolved role references, aggregated ClusterRoles, non-resource URL rules and User or Group subjects produce an error. To compare a binding to a built-in ClusterRole, include its supported rule definition. Local snapshots must be under operator-selected parent directories. The loader rejects symlinks at the selected root and below it.

A pass describes the difference between the supplied manifests within the catalog. Standing privileges, other API resources, policies outside the snapshot and changes made directly to a running cluster require separate review. If you need an initial inventory of cataloged grants, compare an empty directory as the base with the desired manifests as the proposed snapshot.

## Run it in GitHub pull requests

The included workflow compares the tracked `policy/rbac/` directory at the PR base with GitHub’s proposed merge tree. It executes the base revision’s evaluator and reads the proposed manifests as Git data. The job uses a read-only repository token and requires no deployment secrets. To use another manifest directory, set `MANIFEST_DIR` in the CI helper on the base branch. [PR workflow](.github/workflows/rbac.yml) · [Snapshot helper](ci/compare.py)

To enforce the decision at merge time, require the **RBAC privilege diff** check and require an up-to-date branch. Protect the workflow and scanner with required code-owner review or enforce the workflow through an organization ruleset. A contributor who can replace the required workflow can change the check itself. The scanner and workflow must already exist on the base branch before evaluating subsequent PRs.

## Verify locally

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest ci.test_compare -v
```

The tests cover binding-only permission changes, namespace and object-name expansion, duplicate grants, supported subresources, unresolved references, malformed YAML/JSON and extraction of tracked manifests from Git snapshots.
