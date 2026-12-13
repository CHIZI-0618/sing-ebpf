//go:build with_ebpf && (linux || android)

package singebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem private_lookup PrivateLookup native/private_lookup.bpf.c

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem map_count MapCount native/map_count.bpf.c -- -g

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem tc TC native/tc.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem tc_storage TCStorage native/tc_storage.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup Cgroup native/cgroup.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_mark CgroupMark native/cgroup_mark.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_storage CgroupStorage native/cgroup_storage.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_mark_storage CgroupMarkStorage native/cgroup_mark_storage.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_storage_coarse CgroupStorageCoarse native/cgroup_storage_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_mark_storage_coarse CgroupMarkStorageCoarse native/cgroup_mark_storage_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_coarse CgroupCoarse native/cgroup_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_mark_coarse CgroupMarkCoarse native/cgroup_mark_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid CgroupTGID native/cgroup_tgid.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_mark CgroupTGIDMark native/cgroup_tgid_mark.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_storage CgroupTGIDStorage native/cgroup_tgid_storage.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_mark_storage CgroupTGIDMarkStorage native/cgroup_tgid_mark_storage.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_storage_coarse CgroupTGIDStorageCoarse native/cgroup_tgid_storage_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_mark_storage_coarse CgroupTGIDMarkStorageCoarse native/cgroup_tgid_mark_storage_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_coarse CgroupTGIDCoarse native/cgroup_tgid_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem cgroup_tgid_mark_coarse CgroupTGIDMarkCoarse native/cgroup_tgid_mark_coarse.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem shared_network SharedNetwork native/shared_network.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel,bpfeb -tags with_ebpf -go-package bpfgen -output-dir internal/bpfgen -output-stem icmp_echo_reply ICMPEchoReply native/icmp_echo_reply.bpf.c
