#!/usr/bin/env bash
set -euo pipefail
commit="$1"
work="$2"
case "$commit" in
  250657e3e4fa0189d0ebf710093551ba4a1ea9c1|1e78a68a8f974ec6f1723e225894feac15741a07|31ad3057811b3f1d6a885e4817293f92ff403fc0|0c1f1f5962a81ce4cb1f0801400edba4592b1512|79b0613b1469034890f89c55eca1f22691874e5b|fdd8df22a4c485d57c14f4b920373d42165c864e|04b584496c298e636f429dbcda94f4d338a61e2c) ;;
  *) echo "unsupported GKI commit: $commit" >&2; exit 1 ;;
esac
mkdir -p "$work"
curl --fail --location --retry 5 --retry-all-errors \
  "https://android.googlesource.com/kernel/common/+archive/$commit.tar.gz" \
  -o "$work/kernel.tar.gz.tmp"
gzip -t "$work/kernel.tar.gz.tmp"
mv "$work/kernel.tar.gz.tmp" "$work/kernel.tar.gz"
mkdir -p "$work/linux-gki"
tar -xzf "$work/kernel.tar.gz" -C "$work/linux-gki"
cd "$work/linux-gki"
cp arch/x86/configs/gki_defconfig .config
# Keep the Android common source and GKI baseline. Built-in VM transport and
# test-only networking are additions needed to boot the same test harness.
scripts/config --disable SECURITY_SELINUX \
  --enable BPF --enable BPF_SYSCALL --enable BPF_JIT --enable BPF_EVENTS \
  --enable CGROUPS --enable CGROUP_BPF --enable NET_NS --enable VETH --enable DUMMY --enable TUN \
  --enable NET_SCHED --enable NET_CLS_BPF --enable NET_CLS_ACT --enable NET_SCH_INGRESS \
  --enable NET_CLS_U32 --enable NET_ACT_BPF --enable NET_ACT_MIRRED \
  --enable NETFILTER --enable NF_CONNTRACK --enable NF_NAT --enable IP_NF_IPTABLES \
  --enable IP_NF_FILTER --enable IP_NF_NAT --enable IP_NF_TARGET_MASQUERADE --enable NETFILTER_XT_NAT \
  --enable IPV6 --enable IP_ADVANCED_ROUTER --enable IP_MULTIPLE_TABLES --enable IPV6_MULTIPLE_TABLES \
  --enable VIRTIO --enable VIRTIO_PCI --enable VIRTIO_CONSOLE --enable VIRTIO_NET \
  --enable NET_9P --enable NET_9P_VIRTIO --enable 9P_FS --enable DEVTMPFS --enable DEVTMPFS_MOUNT
# Recent Android common trees exceed the host pahole per-CPU variable limit
# while producing kernel BTF. The eBPF objects are BTF-free, and upstream
# compatibility jobs separately exercise the optional BTF-backed paths.
case "$commit" in
  fdd8df22a4c485d57c14f4b920373d42165c864e|04b584496c298e636f429dbcda94f4d338a61e2c)
    scripts/config --disable DEBUG_INFO_BTF --disable DEBUG_INFO_BTF_MODULES
    ;;
esac
make olddefconfig
make -j"$(nproc)" bzImage
cp arch/x86/boot/bzImage "$work/bzImage"
cp .config "$work/kernel.config"
