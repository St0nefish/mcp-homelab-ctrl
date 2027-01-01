#!/bin/sh
# Write the node helper's read-only k3s kubeconfig from the token of
# packaging/k3s/hlctrl-read.yaml. Run as root on the k3s node, after applying that file.
# Prints nothing secret. An optional argument names another file to write.
set -eu
umask 077
out=${1:-/root/.config/hlctrl/k3s-read.kubeconfig}
field() { k3s kubectl -n hlctrl get secret hlctrl-read-token -o "jsonpath={.data.$1}"; }
token=$(field token | base64 -d)
ca=$(field 'ca\.crt')
if [ -z "$token" ] || [ -z "$ca" ]; then
  echo "the hlctrl-read-token Secret holds no token yet; try again in a moment" >&2
  exit 1
fi
mkdir -p "$(dirname "$out")"
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<KUBECONFIG
apiVersion: v1
kind: Config
clusters:
  - name: k3s
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: $ca
users:
  - name: hlctrl-read
    user:
      token: $token
contexts:
  - name: hlctrl-read
    context: {cluster: k3s, user: hlctrl-read}
current-context: hlctrl-read
KUBECONFIG
mv -f "$tmp" "$out"
echo "wrote $out"
