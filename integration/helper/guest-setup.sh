#!/bin/bash
# guest-setup.sh - install the node helper and the helper suite's fixtures in the test VM.
#
# Runs as root INSIDE the guest (integration/scripts/provision-helper.sh copies it in with
# its inputs and runs it with sudo). Usage:
#
#   guest-setup.sh <staging dir>
#
# The staging dir holds:
#   hlctrl-priv                 the static helper binary
#   hlctrl-priv.socket          \
#   hlctrl-priv@.service         } packaging/systemd/, installed unchanged
#   hlctrl-priv.tmpfiles.conf   /
#   50-hlctrl.conf              packaging/sshd/, installed unchanged
#   policy.yaml                 integration/helper/policy.yaml
#   authorized_key              the public key the suite connects as `hlctrl` with
#   allowed_sources             the key's from= ranges, one line, comma-separated
#
# It installs what packaging/ansible/hlctrl-priv installs on a node (user, key, binary,
# units, tmpfiles, sysctl, sshd Match block, policy), then the fixtures the suite's
# assertions name: the datasets and directories behind the policy's roots, the compose
# projects, and a second local user (`hlpeer`, in group hlctrl) for the peer-uid case.
set -euo pipefail

STAGE="${1:?usage: guest-setup.sh <staging dir>}"
HLCTRL_UID=970
PEER_USER=hlpeer
BIN=/usr/local/libexec/hlctrl-priv

step() { echo "==> [guest] $*"; }

# ---------------------------------------------------------------------------
# The hlctrl account (§3.1)
# ---------------------------------------------------------------------------
step "hlctrl account (uid ${HLCTRL_UID})"
if ! getent group hlctrl >/dev/null; then
  groupadd --system --gid "${HLCTRL_UID}" hlctrl
fi
# Shell /bin/sh: sshd runs ForceCommand through the login shell.
if ! getent passwd hlctrl >/dev/null; then
  useradd --system --uid "${HLCTRL_UID}" --gid hlctrl --home-dir /var/lib/hlctrl \
    --no-create-home --shell /bin/sh hlctrl
fi
usermod --shell /bin/sh hlctrl
[[ "$(id -u hlctrl)" == "${HLCTRL_UID}" ]] || {
  echo "hlctrl exists with uid $(id -u hlctrl), expected ${HLCTRL_UID}" >&2
  exit 1
}
passwd -l hlctrl >/dev/null
install -d -o root -g root -m 0755 /var/lib/hlctrl /etc/ssh/authorized_keys.d
sources="$(cat "${STAGE}/allowed_sources")"
[[ "${sources}" =~ ^[0-9A-Fa-f.:/,]+$ ]] || {
  echo "allowed_sources is not a list of addresses: '${sources}'" >&2
  exit 1
}
printf 'restrict,from="%s" %s\n' "${sources}" "$(cat "${STAGE}/authorized_key")" \
  >/etc/ssh/authorized_keys.d/hlctrl
chown root:root /etc/ssh/authorized_keys.d/hlctrl
chmod 0644 /etc/ssh/authorized_keys.d/hlctrl

# ---------------------------------------------------------------------------
# Binary, units, tmpfiles, sysctl
# ---------------------------------------------------------------------------
step "helper binary and units"
install -d -o root -g root -m 0755 "$(dirname "${BIN}")"
install -o root -g root -m 0755 "${STAGE}/hlctrl-priv" "${BIN}"
"${BIN}" --version
install -o root -g root -m 0644 "${STAGE}/hlctrl-priv.socket" /etc/systemd/system/hlctrl-priv.socket
install -o root -g root -m 0644 "${STAGE}/hlctrl-priv@.service" /etc/systemd/system/hlctrl-priv@.service
install -o root -g root -m 0644 "${STAGE}/hlctrl-priv.tmpfiles.conf" /etc/tmpfiles.d/hlctrl-priv.conf
systemd-tmpfiles --create /etc/tmpfiles.d/hlctrl-priv.conf
printf 'fs.protected_hardlinks = 1\n' >/etc/sysctl.d/50-hlctrl.conf
sysctl -q -w fs.protected_hardlinks=1

# ---------------------------------------------------------------------------
# sshd Match block (§3.1, §13.2 step 5)
# ---------------------------------------------------------------------------
step "sshd Match block"
install -o root -g root -m 0644 "${STAGE}/50-hlctrl.conf" /etc/ssh/sshd_config.d/50-hlctrl.conf
sshd -t
effective=$(sshd -T -C user=hlctrl,host=x,addr=127.0.0.1)
# Every keyword of the block, as packaging/ansible/hlctrl-priv asserts them.
for want in \
  'authenticationmethods publickey' \
  'passwordauthentication no' \
  'kbdinteractiveauthentication no' \
  "forcecommand ${BIN} relay" \
  'allowtcpforwarding no' \
  'allowstreamlocalforwarding no' \
  'permittunnel no' \
  'x11forwarding no' \
  'allowagentforwarding no' \
  'permittty no' \
  'permituserrc no' \
  'gatewayports no' \
  'permitlisten none' \
  'permitopen none'; do
  grep -qx "${want}" <<<"${effective}" || {
    echo "sshd -T for hlctrl lacks '${want}'" >&2
    exit 1
  }
done
# The block must not leak onto other users (open item §15.7): their forwarding stays.
other=$(sshd -T -C user=deployer,host=x,addr=127.0.0.1)
if grep -qx "forcecommand ${BIN} relay" <<<"${other}" ||
  grep -qx 'allowtcpforwarding no' <<<"${other}"; then
  echo "the hlctrl Match block applies to deployer too" >&2
  exit 1
fi
systemctl reload ssh 2>/dev/null || systemctl restart ssh

# ---------------------------------------------------------------------------
# Policy (§5)
# ---------------------------------------------------------------------------
step "policy"
install -d -o root -g root -m 0755 /etc/hlctrl
install -o root -g root -m 0644 "${STAGE}/policy.yaml" /etc/hlctrl/policy.yaml

# ---------------------------------------------------------------------------
# Fixtures: the roots' datasets and directories
# ---------------------------------------------------------------------------
step "ZFS fixtures"
for ds in testpool/hl testpool/hl/apps testpool/hl/files testpool/hl/blocked; do
  zfs list -H -o name "${ds}" >/dev/null 2>&1 || zfs create "${ds}"
done
chmod 0755 /testpool/hl /testpool/hl/apps /testpool/hl/files

# Ownership fixtures (numeric ids no account has, so inheritance is unambiguous).
install -d -o 1234 -g 1234 -m 0750 /testpool/hl/files/owned
install -d -o 1234 -g 2345 -m 2775 /testpool/hl/files/sgid
install -d -o root -g root -m 0755 /testpool/hl/files/blocked /testpool/hl/files/shared
# A setuid file, for "an edit of an existing setuid file is refused".
printf 'suid\n' >/testpool/hl/files/suid-file
chmod 04755 /testpool/hl/files/suid-file
# A plain directory outside every root, for escapes to point at.
install -d -o root -g root -m 0755 /srv/hlctrl-outside
printf 'outside\n' >/srv/hlctrl-outside/target
chmod 0644 /srv/hlctrl-outside/target
# Symlink escapes: in the middle of a path, as the final component, to /etc.
ln -sfn /srv/hlctrl-outside /testpool/hl/files/mid-link
ln -sfn /srv/hlctrl-outside/target /testpool/hl/files/final-link
ln -sfn /etc /testpool/hl/files/etc-link

step "root-filesystem fixtures"
install -d -o root -g root -m 0755 /srv/hlctrl-itest
# The hardlink to /etc/shadow is made last (below): useradd/usermod replace
# /etc/shadow by rename, which would leave an earlier link on the old inode.

# The projects root of the compose, cli and mcp suites: their harness
# (hlctrl-test-harness compose::ProjectDir) seeds projects here as the login user.
LOGIN_USER="${SUDO_USER:-deployer}"
install -d -o "${LOGIN_USER}" -g "${LOGIN_USER}" -m 0755 /srv/hlctrl-compose-itest

step "btrfs fixtures"
if ! btrfs subvolume show /testbtrfs/hl >/dev/null 2>&1; then
  btrfs subvolume create /testbtrfs/hl
fi
if ! btrfs subvolume show /testbtrfs/hl/vol1 >/dev/null 2>&1; then
  btrfs subvolume create /testbtrfs/hl/vol1
fi
install -d -o root -g root -m 0755 /testbtrfs/hl/vol1/.snapshots
# Where the mcp suite's btrfs_node creates and deletes subvolumes
# (`btrfs.subvolumes` in policy.yaml).
install -d -o root -g root -m 0755 /testbtrfs/hl/itest
# A btrfs projects root (`lcapps` in policy.yaml): the lifecycle suite's
# subvolume-backed projects (helper_lifecycle.rs).
install -d -o root -g root -m 0755 /testbtrfs/lcapps
printf 'btrfs data\n' >/testbtrfs/hl/vol1/data.txt

# ---------------------------------------------------------------------------
# Fixtures: compose projects under the `apps` root
# ---------------------------------------------------------------------------
step "compose projects"
project() {
  local name="$1" yaml="$2"
  install -d -o root -g root -m 0755 "/testpool/hl/apps/${name}"
  printf '%s' "${yaml}" >"/testpool/hl/apps/${name}/compose.yaml"
  chmod 0644 "/testpool/hl/apps/${name}/compose.yaml"
}

# A project the happy paths bring up and down.
project web 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - ./data:/data
'
install -d -o root -g root -m 0755 /testpool/hl/apps/web/data

# compose.drift (#417): a service with an env_file, one with a `type: image` volume
# and a plain one. The test brings it up and drift must call each container current.
project drifty 'services:
  plain:
    image: alpine:3.21
    command: ["sleep", "600"]
  envf:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ./app.env
  imgvol:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - type: image
        source: alpine:3.21
        target: /probe
        image:
          subpath: bin
'
printf 'DRIFTY=1\n' >/testpool/hl/apps/drifty/app.env
chmod 0644 /testpool/hl/apps/drifty/app.env

# A project whose secrets/ the secret ops write into, and the lock tests lock.
project db 'services:
  db:
    image: alpine:3.21
    command: ["sleep", "600"]
'
install -d -o root -g root -m 0700 /testpool/hl/apps/db/secrets
printf 'existing-secret-value\n' >/testpool/hl/apps/db/secrets/x
printf 'k\n' >/testpool/hl/apps/db/secrets/x.key
printf '{}\n' >/testpool/hl/apps/db/secrets/acme.json
chmod 0400 /testpool/hl/apps/db/secrets/*

# docker.container_detail env withholding: the service takes its env from a
# NESTED dotenv file under secrets/ plus one plain variable.
project envdetail 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ./secrets/sub/app.env
    environment:
      PLAIN: visible-value
'
install -d -o root -g root -m 0700 /testpool/hl/apps/envdetail/secrets /testpool/hl/apps/envdetail/secrets/sub
printf 'DB_PASS=nested-secret-value\n' >/testpool/hl/apps/envdetail/secrets/sub/app.env
chmod 0400 /testpool/hl/apps/envdetail/secrets/sub/app.env

# compose.oneshot (§10.5): one-shot runs in a service whose env comes from a
# file under secrets/, and in a service gated by a profile. Never brought up.
project oneshot 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ./secrets/app.env
  tool:
    image: alpine:3.21
    profiles: [tools]
    env_file: ./secrets/app.env
'
install -d -o root -g root -m 0700 /testpool/hl/apps/oneshot/secrets
printf 'ONESHOT_TOKEN=oneshot-secret-value\n' >/testpool/hl/apps/oneshot/secrets/app.env
chmod 0400 /testpool/hl/apps/oneshot/secrets/app.env

# A one-shot into a privileged service: a tenant needs the allowance's `privileged` to
# run it at all and `exec_privileged` to run anything in it; an admin needs neither.
project privshot 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    privileged: true
'

# The baseline ceiling (helper_baseline_ceiling): a privileged service binding /etc
# read-only. The test rewrites its compose file and restores it.
project ratchet 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    privileged: true
    volumes:
      - /etc:/host-etc:ro
'

# Bind-check refusals (§10.3): a host /etc, and the project's own secrets/.
project etcbind 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - /etc:/host-etc:ro
'
project secbind 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - ./secrets:/run/app-secrets:ro
'
install -d -o root -g root -m 0700 /testpool/hl/apps/secbind/secrets
printf 'v\n' >/testpool/hl/apps/secbind/secrets/token
chmod 0400 /testpool/hl/apps/secbind/secrets/token
# Delivery of another project's secret (floor:foreign_secret).
project secforeign 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ../secbind/secrets/token
'
# A writable bind above another bind's source (writable_contains_mount).
project bindnest 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - ./data:/data
  web:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - ./data/conf:/etc/app:ro
'
install -d -o root -g root -m 0755 /testpool/hl/apps/bindnest/data /testpool/hl/apps/bindnest/data/conf
# A writable bind over a file compose reads (writable_contains_compose_file).
project bindread 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ./conf/app.env
    volumes:
      - ./conf:/conf
'
install -d -o root -g root -m 0755 /testpool/hl/apps/bindread/conf
printf 'A=1\n' >/testpool/hl/apps/bindread/conf/app.env
# A remote extends, refused before compose could fetch it (remote_include).
project remoteinc 'services:
  app:
    extends:
      file: https://github.com/example/stack.git
      service: base
'
# An scp-like git extends of any user, refused the same way.
project remotescp 'services:
  app:
    extends:
      file: deploy@git.example.org:infra/stack.yml
      service: base
'
# A value compose interpolates from another directory's secrets/ (secrets_interpolation):
# outside the project's scrub set, so refused for every caller, the admin included.
project keepinterp 'include:
  - path: ./inc.yml
    env_file: ../interpsrc/secrets/vars.env
'
printf 'services:\n  app:\n    image: alpine:3.21\n    command: ["sleep", "600"]\n' >/testpool/hl/apps/keepinterp/inc.yml
install -d -o root -g root -m 0755 /testpool/hl/apps/interpsrc
install -d -o root -g root -m 0700 /testpool/hl/apps/interpsrc/secrets
printf 'TAG=3.21\n' >/testpool/hl/apps/interpsrc/secrets/vars.env
chmod 0400 /testpool/hl/apps/interpsrc/secrets/vars.env

# Variables in the paths compose reads (§10.3 rule 6): resolved from the project's own
# .env and judged as if written literally. envinterp's paths are its own (the included
# file's ${PROJECT_BASE_PATH} is the including project's, not the child .env's);
# envinterpout's resolve into another project's secrets/ or not at all.
# shellcheck disable=SC2016 # ${...} is compose's, written literally
project envinterp 'include:
  - ${PROJECT_BASE_PATH}/child/inc.yaml
services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file: ${PROJECT_BASE_PATH}/secrets/app.env
'
printf 'PROJECT_BASE_PATH=/testpool/hl/apps/envinterp\n' >/testpool/hl/apps/envinterp/.env
install -d -o root -g root -m 0700 /testpool/hl/apps/envinterp/secrets
printf 'INTERP_A=1\n' >/testpool/hl/apps/envinterp/secrets/app.env
chmod 0400 /testpool/hl/apps/envinterp/secrets/app.env
install -d -o root -g root -m 0755 /testpool/hl/apps/envinterp/child
printf 'PROJECT_BASE_PATH=/testpool/hl/apps/db\n' >/testpool/hl/apps/envinterp/child/.env
# shellcheck disable=SC2016 # ${...} is compose's, written literally
printf 'services:\n  child:\n    image: alpine:3.21\n    command: ["sleep", "600"]\n    env_file: ${PROJECT_BASE_PATH}/child/x.env\n' >/testpool/hl/apps/envinterp/child/inc.yaml
printf 'INTERP_B=1\n' >/testpool/hl/apps/envinterp/child/x.env
# shellcheck disable=SC2016 # ${...} is compose's, written literally
project envinterpout 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    env_file:
      - ${PROJECT_BASE_PATH}/secrets/x
      - ${INTERP_UNSET}/x.env
'
printf 'PROJECT_BASE_PATH=/testpool/hl/apps/db\n' >/testpool/hl/apps/envinterpout/.env

# Bind rules (§10.3): the host-metrics class and socket proxies (any service whose only
# host mount is the docker socket, whatever its image), judged per caller (a tenant needs
# an allowance for them, an admin none). Only rendered (compose.config) and refused
# (compose.run), never started. The suite tags a local alpine as
# tecnativa/docker-socket-proxy:hlctrl-local before it judges them; hlctrl-absent never
# exists.
project bindclass 'services:
  metrics:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - /proc:/host/proc:ro
      - /sys:/host/sys:ro
  rwmetrics:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - /proc:/host/proc
  readproxy:
    image: tecnativa/docker-socket-proxy:latest
    environment:
      CONTAINERS: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  writeproxy:
    image: tecnativa/docker-socket-proxy:latest
    environment:
      POST: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  optedin:
    image: docker.io/tecnativa/docker-socket-proxy:latest
    environment:
      POST: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  privproxy:
    image: tecnativa/docker-socket-proxy:latest
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  plain:
    image: alpine:3.21
    command: ["sleep", "600"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
'
# A read-tier proxy whose image is a local tag the registry has never served (the
# suite tags alpine with it): it runs as written, for an admin and then for a tenant
# once the admin's run recorded its socket in the baseline; the helper pulls and pins
# nothing.
project proxylocal 'services:
  localproxy:
    image: tecnativa/docker-socket-proxy:hlctrl-local
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
'

# Compose capabilities (§10.10), judged per caller: a tenant needs an allowance for each,
# an admin none. capdeny is only rendered and refused (the suite creates the hand-made
# bridge network hlctrl-loose that loosenet attaches to); capok, whose only service sets
# one capability, is brought up and down.
project capdeny 'networks:
  hostnet:
    external: true
    name: host
  loose:
    external: true
    name: hlctrl-loose
services:
  loosenet:
    image: alpine:3.21
    command: ["sleep", "600"]
    networks: [loose]
  hostnet:
    image: alpine:3.21
    command: ["sleep", "600"]
    networks: [hostnet]
  granted:
    image: alpine:3.21
    command: ["sleep", "600"]
    cap_add: [NET_ADMIN]
    group_add: [video]
  wrongcap:
    image: alpine:3.21
    command: ["sleep", "600"]
    cap_add: [NET_ADMIN, SYS_ADMIN]
  ungranted:
    image: alpine:3.21
    command: ["sleep", "600"]
    network_mode: host
    privileged: true
  logsys:
    image: alpine:3.21
    command: ["sleep", "600"]
    logging:
      driver: syslog
    oom_score_adj: -500
'
project capok 'services:
  app:
    image: alpine:3.21
    command: ["sleep", "600"]
    cap_add: [NET_ADMIN]
'

# ---------------------------------------------------------------------------
# A second local user for the peer-uid case (§14.4 case 10)
# ---------------------------------------------------------------------------
step "peer test user"
if ! getent passwd "${PEER_USER}" >/dev/null; then
  useradd --create-home --shell /bin/bash "${PEER_USER}"
fi
usermod -aG hlctrl "${PEER_USER}"

# ---------------------------------------------------------------------------
# NFS server, for zfs share/unshare (optional: the base image may lack it)
# ---------------------------------------------------------------------------
if ! command -v exportfs >/dev/null 2>&1; then
  step "nfs-kernel-server (not in the base image; installing)"
  if ! timeout 300 bash -c 'DEBIAN_FRONTEND=noninteractive apt-get -qq update &&
      DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nfs-kernel-server' >/dev/null; then
    echo "WARNING: nfs-kernel-server could not be installed; the NFS share case will fail" >&2
  fi
fi

# ---------------------------------------------------------------------------
# sanoid, for the sanoid.* ops (required)
# ---------------------------------------------------------------------------
# The base image carries sanoid (packer/scripts/provision.sh). An image built before it did
# gets the Ubuntu package here, with retries; when that fails too, provisioning fails: a
# guest without sanoid cannot run the sanoid case, and must not get as far as the suite.
if ! command -v sanoid >/dev/null 2>&1; then
  step "sanoid (not in this older base image; installing)"
  for attempt in 1 2 3; do
    if timeout 300 bash -c 'DEBIAN_FRONTEND=noninteractive apt-get -qq update &&
        DEBIAN_FRONTEND=noninteractive apt-get -qq install -y sanoid' >/dev/null; then
      break
    fi
    echo "sanoid install attempt ${attempt}/3 failed" >&2
    if [[ "${attempt}" -lt 3 ]]; then sleep $((attempt * 15)); fi
  done
  if ! command -v sanoid >/dev/null 2>&1; then
    echo "ERROR: sanoid is not in the base image and could not be installed from the archive;" >&2
    echo "       rebuild the VM base image (integration/packer/scripts/provision.sh installs it)" >&2
    exit 1
  fi
fi
# The policy's sanoid.config. The package may ship no sanoid.conf: then a minimal one
# (a template and a recursive section for the suite's files dataset) is made. An existing
# one is left alone. When the package did not place its defaults file in /etc/sanoid, the
# package's copy is installed there, as managed nodes have it. An existing file's ownership
# and mode are never changed, and the directory's are never adjusted here: the helper refuses
# an untrusted defaults file, and the sanoid case then fails loudly instead of the setup
# hiding it (docs: integration/README.md).
step "sanoid.conf"
install -d -o root -g root -m 0755 /etc/sanoid
if [[ ! -e /etc/sanoid/sanoid.conf ]]; then
  cat >/etc/sanoid/sanoid.conf <<'EOF'
# hlctrl helper VM suite
[template_itest]
	autosnap = yes
	autoprune = yes
	hourly = 2
	daily = 1
	monthly = 0
	yearly = 0

[testpool/hl/files]
	use_template = itest
	recursive = yes
EOF
  chown root:root /etc/sanoid/sanoid.conf
  chmod 0644 /etc/sanoid/sanoid.conf
fi
if [[ ! -e /etc/sanoid/sanoid.defaults.conf && -e /usr/share/sanoid/sanoid.defaults.conf ]]; then
  echo "placing the package's sanoid.defaults.conf in /etc/sanoid"
  install -o root -g root -m 0644 /usr/share/sanoid/sanoid.defaults.conf /etc/sanoid/sanoid.defaults.conf
fi

# ---------------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------------
step "hardlink to /etc/shadow inside the local root"
# Made by root, on the root filesystem /etc is on (§14.4 case 2). After every
# account change above, so it is a link to the live /etc/shadow.
rm -f /srv/hlctrl-itest/shadow-link
ln /etc/shadow /srv/hlctrl-itest/shadow-link
[[ "$(stat -c %h /etc/shadow)" == 2 ]]

step "enable hlctrl-priv.socket"
systemctl daemon-reload
systemctl enable hlctrl-priv.socket
# restart, not start: a re-provision may have changed the socket path.
systemctl restart hlctrl-priv.socket
systemctl is-active hlctrl-priv.socket
stat -c '%U:%G %a %n' /run/hlctrl-priv.sock
step "done"
