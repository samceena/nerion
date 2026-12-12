# How Nerion works [Draft - work in progress]

Nerion takes a set of YAML files or a running Kubernetes cluster as input.
Regardless of where the input comes from, Nerion looks at the NetworkPolicies, the namespaces, and the labels of the workloads (Pods, Deployments, etc.) the policies apply to.

For example, given these policies:

```yaml
# Policy 1: deny all ingress in namespace shop
metadata: { name: deny-all, namespace: shop }
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
# Policy 2: allow only pod-b to reach the api pods in shop
metadata: { name: allow-pod-b, namespace: shop }
spec:
  podSelector: { matchLabels: { app: api } }
  ingress:
  - from:
    - podSelector: { matchLabels: { app: pod-b } }
```

plus some workloads (Pods, Deployments), not in the YAML above.

What the Input looks like after the loader merges everything, a flat lists where each object keeps its namespace:

```
Input {
  NetworkPolicies: [
    {Name: "deny-all",    Namespace: "shop", ...},
    {Name: "allow-pod-b", Namespace: "shop", ...},
  ],
  Workloads: [
    {Name: "api", Namespace: "shop", Labels: app=api},
    {Name: "web", Namespace: "shop", Labels: app=web},
  ]
}
```

With this input, the checks runs the following:

**NR001: "Namespace with workloads but no policies?"**
It counts policies per namespace. `shop` has two, so there's no finding.

**NR002: "Is there an ingress default-deny?"**
Yes: `deny-all` selects every pod in `shop` (`podSelector: {}`) and covers Ingress, so there's no finding.

**NR003: "Does a policy select zero pods?"**
It looks at each policy against the workloads in its namespace:
- `deny-all` has `{}`, which is never flagged.
- `allow-pod-b` has `app=api`, which matches the `api` workload, so there's no finding.

**NR004: "Allow-all rule?"**
It looks at each rule in each policy:
- `deny-all` has no rules, so there's nothing to flag.
- `allow-pod-b` allows from `podSelector app=pod-b`, which is specific, so there's no finding.

**NR005: "Egress to the whole internet?"**
No policy has an explicit `0.0.0.0/0` egress rule, so there's no finding.

**NR006: "Is there an egress default-deny?"** *(opt-in, off by default)*
No. Neither policy isolates egress, so pods in `shop` can still reach anything, including the internet (for example, `curl` from inside a pod works). With `--enable-checks NR006` this is a Low finding; by default it's only noted as "not checked".

**Result: zero findings by default** (one Low finding, NR006, if enabled). Ingress default-deny plus specific allows is the recommended pattern. Egress default-deny is stricter and mostly used in regulated environments like payments.
