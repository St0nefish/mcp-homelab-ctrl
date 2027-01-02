#!/bin/sh
# Let the controller deploy to a k3s namespace: make the namespace if it is missing, and bind
# the hlctrl-deploy role (packaging/k3s/hlctrl-deploy.yaml) in it. Run as root on the k3s node.
# To take it back: k3s kubectl -n <namespace> delete rolebinding hlctrl-deploy
set -eu
[ $# -gt 0 ] || { echo "usage: $0 <namespace>..." >&2; exit 2; }
for ns in "$@"; do
  case $ns in
    kube-*|hlctrl) echo "$ns holds the cluster's or the controller's own rights: refused" >&2; exit 2 ;;
    ''|*[!a-z0-9-]*) echo "not a namespace name: $ns" >&2; exit 2 ;;
  esac
done
for ns in "$@"; do
  k3s kubectl get namespace "$ns" >/dev/null 2>&1 || k3s kubectl create namespace "$ns"
  k3s kubectl apply -f - <<BINDING
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: hlctrl-deploy
  namespace: "$ns"
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: hlctrl-deploy
subjects:
  - kind: ServiceAccount
    name: hlctrl-deploy
    namespace: hlctrl
BINDING
done
