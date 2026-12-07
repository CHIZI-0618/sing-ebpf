#!/usr/bin/env bash
set -euo pipefail
version="$1"
work="$2"
case "$version" in
  4.19.325) checksum=607bed7de5cda31a443df4c8a78dbe5e8a9ad31afde2a4d28fe99ab4730e8de1 ;;
  5.4.290) checksum=6cc73cf2a7f50580f7d8c7e99d2f2e8ada8b7d2f4e76f5896f0daf691cc2a456 ;;
  5.10.240) checksum=8d88c3977226d666554b75f480d1e6c5f4e4d2acdf2a3462840c6bac88634d13 ;;
  5.15.227) checksum=e866c524090e8d268eb49431f747ed561ef7fa27030073f40c4bf2e6bc9bd5fe ;;
  6.1.194) checksum=d89a1bde5bb55bd15cb2a25403b71b16f34df137108280469c69323ba3ab155b ;;
  6.6.110) checksum=1bf20daf5543b8759f325e55fb0da4913715e68741627a13380e66aaf219fb1d ;;
  6.12.121) checksum=7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608 ;;
  6.18.67) checksum=5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c ;;
  7.3.8) checksum=92e118f37ec9971bb20f91144cc5907fac4af7899f60109681ce2462e0e22eec ;;
  *) echo "unsupported test kernel: $version" >&2; exit 1 ;;
esac
mkdir -p "$work"
curl --fail --location --retry 3 "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar.xz" -o "$work/kernel.tar.xz"
printf '%s  %s\n' "$checksum" "$work/kernel.tar.xz" | sha256sum --check
tar -xJf "$work/kernel.tar.xz" -C "$work"
cd "$work/linux-$version"
make x86_64_defconfig
scripts/config --disable DEBUG_INFO --disable DEBUG_INFO_BTF --disable SECURITY_SELINUX \
  --enable BPF --enable BPF_SYSCALL --enable BPF_JIT --enable BPF_EVENTS \
  --enable CGROUPS --enable CGROUP_BPF --enable NET_NS --enable VETH --enable DUMMY --enable TUN \
  --enable NET_SCHED --enable NET_CLS_BPF --enable NET_CLS_ACT --enable NET_SCH_INGRESS \
  --enable NET_CLS_U32 --enable NET_ACT_BPF --enable NET_ACT_MIRRED \
  --enable NETFILTER --enable NF_CONNTRACK --enable NF_NAT --enable IP_NF_IPTABLES \
  --enable IP_NF_FILTER --enable IP_NF_NAT --enable IP_NF_TARGET_MASQUERADE --enable NETFILTER_XT_NAT \
  --enable IPV6 --enable IP_ADVANCED_ROUTER --enable IP_MULTIPLE_TABLES --enable IPV6_MULTIPLE_TABLES \
  --enable VIRTIO --enable VIRTIO_PCI --enable VIRTIO_CONSOLE --enable VIRTIO_NET \
  --enable NET_9P --enable NET_9P_VIRTIO --enable 9P_FS --enable DEVTMPFS --enable DEVTMPFS_MOUNT \
  --enable INET_DIAG --enable INET_UDP_DIAG --enable INET_DIAG_DESTROY
case "$version" in
  6.12.*|6.18.*|7.*) scripts/config --enable NETKIT ;;
esac
case "$version" in
  6.18.*|7.*) scripts/config --enable DEBUG_INFO --enable DEBUG_INFO_DWARF4 --disable DEBUG_INFO_NONE --enable DEBUG_INFO_BTF --enable BPF_ITER ;;
esac
make olddefconfig
grep -qx 'CONFIG_INET_UDP_DIAG=y' .config
grep -qx 'CONFIG_INET_DIAG_DESTROY=y' .config
case "$version" in
  6.12.*|6.18.*|7.*) grep -qx 'CONFIG_NETKIT=y' .config ;;
esac
make -j"$(nproc)" bzImage
cp arch/x86/boot/bzImage "$work/bzImage"
cp .config "$work/kernel.config"
