# shellcheck shell=bash
# The bridge NIC of a test VM, shared by vm-test.sh (CI) and qemu/launch-vm.sh (local).
# Source it; it defines functions only.
#
# The MAC must be unique per running VM: pfSense keys DHCP leases by MAC and Unbound
# registers one hostname per lease, so two VMs on the LAN bridge with the same MAC share a
# lease and only one hostname resolves (the other gets NXDOMAIN until wait-ssh gives up).
# The first NIC is user-mode (SLIRP), private to each QEMU process, so its fixed MAC
# (52:54:00:00:00:01, baked into the base image's netplan) cannot collide.

# bridge_mac_for <namespace>
#   Keeps QEMU's 52:54:00 prefix and takes the low three bytes from a hash of the namespace
#   (ci-<run_id> in CI, "local" otherwise): stable for a namespace, distinct across runs.
bridge_mac_for() {
  local ns=${1:?usage: bridge_mac_for <namespace>} h
  h=$(printf '%s' "$ns" | md5sum)
  printf '52:54:00:%s:%s:%s\n' "${h:0:2}" "${h:2:2}" "${h:4:2}"
}

# bridge_network_config <mac>
#   Prints a cloud-init network-config (netplan v2) that brings the NIC with <mac> up as
#   eth-lan on DHCP. The base image's netplan (packer/scripts/provision.sh) matches the
#   bridge NIC by the OLD constant MAC, so the guest has to be told this run's MAC. The
#   definition has its own id: one reusing the baked `eth-lan` id would be merged with it
#   and have its `match` overridden by the baked file. Pass the result to
#   `cloud-localds --network-config`.
bridge_network_config() {
  local mac=${1:?usage: bridge_network_config <mac>}
  cat <<NETCFG
network:
  version: 2
  ethernets:
    ci-lan:
      match:
        macaddress: "${mac}"
      set-name: eth-lan
      dhcp4: true
      dhcp-identifier: mac
      dhcp4-overrides:
        route-metric: 200
      optional: true
NETCFG
}
