#!/bin/sh
# Write a kubeconfig of the node helper with a fresh short-lived token, for each credential
# named: `read` (packaging/k3s/hlctrl-read.yaml) and `deploy` (packaging/k3s/hlctrl-deploy.yaml;
# skipped, and an old one removed, while that account does not exist). The token lasts two hours and
# hlctrl-k3s-kubeconfig.timer runs this every 30 minutes, so nothing that does not expire is
# left on the node. Run as root on the k3s node. Prints nothing secret.
set -eu
umask 077
[ $# -gt 0 ] || { echo "usage: $0 read [deploy]" >&2; exit 2; }
dir=${HLCTRL_KUBECONFIG_DIR:-/root/.config/hlctrl}
mkdir -p "$dir"
tmp=
trap 'rm -f "$tmp"' EXIT
ca=$(base64 < /var/lib/rancher/k3s/server/tls/server-ca.crt | tr -d '\n')
for name in "$@"; do
  case $name in
    read) ;;
    deploy)
      found=$(k3s kubectl -n hlctrl get serviceaccount hlctrl-deploy --ignore-not-found -o name)
      if [ -z "$found" ]; then
        rm -f "$dir/k3s-deploy.kubeconfig"
        echo "no service account hlctrl-deploy: the helper reads k3s and changes nothing"
        continue
      fi
      ;;
    *) echo "unknown credential: $name" >&2; exit 2 ;;
  esac
  account=hlctrl-$name
  out=$dir/k3s-$name.kubeconfig
  token=$(k3s kubectl -n hlctrl create token "$account" --duration=2h)
  tmp=$(mktemp "$out.XXXXXX")
  cat > "$tmp" <<KUBECONFIG
apiVersion: v1
kind: Config
clusters:
  - name: k3s
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: $ca
users:
  - name: $account
    user:
      token: $token
contexts:
  - name: $account
    context: {cluster: k3s, user: $account}
current-context: $account
KUBECONFIG
  mv -f "$tmp" "$out"
done
