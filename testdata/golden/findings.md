<!-- nerion-report -->
### Nerion NetworkPolicy report

**5 findings; 3 high, 1 low, 1 info**

| Severity | Check | Namespace | Resource | Message |
|---|---|---|---|---|
| high | NR001 | shop | `Namespace/shop` | namespace "shop" has 2 workload(s) and no NetworkPolicies |
| high | NR004 | shop | `NetworkPolicy/api` | policy "api": spec.ingress[0] has no "from", so it allows traffic from every source |
| high | NR004 | shop | `NetworkPolicy/api` | policy "api": spec.ingress[1] peer 0 selects every namespace (TCP/80\|443) |
| low | NR003 | shop | `NetworkPolicy/typo` | policy "typo" selects no pods |
| info | NR007 | - | `GlobalNetworkPolicy.projectcalico.org/deny-all` | GlobalNetworkPolicy.projectcalico.org "deny-all" is cluster-wide and not evaluated |

_NR006 is off by default. Enable it with `--enable-checks NR006`._
