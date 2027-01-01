#!/usr/bin/env bash
set -euo pipefail

# vmtest boots a minimal guest without a network manager. Real socket tests
# require the same loopback setup that ordinary Linux distributions provide.
ip link set dev lo up
export SING_EBPF_INTEGRATION=1
export SING_EBPF_VERIFIER_AUDIT=1
export PATH="$PWD/.kernel-tests/bin:$PATH"

if [ -n "${SING_EBPF_GKI_PROFILE:-}" ]; then
  case "$SING_EBPF_GKI_PROFILE" in
    5.4|5.10) export SING_EBPF_TEST_TCP_CONSUME=lookup_only ;;
    5.15|6.1|6.6|6.12|6.18) export SING_EBPF_TEST_TCP_CONSUME=lookup_and_delete ;;
    *) echo "unsupported GKI profile: $SING_EBPF_GKI_PROFILE" >&2; exit 1 ;;
  esac
  # GKI profiles test Android common configuration and verifier behaviour.
  # Vendor-specific hooks and permissions still require physical devices.
  .kernel-tests/core.test -test.v
  .kernel-tests/runtime.test -test.v
  exit
fi

# These are expectations for pinned test guests, not production version gates.
# The 5.10 HASH rejects atomic consume; newer guests must exercise that command.
case "$(uname -r)" in
  5.10.*) export SING_EBPF_TEST_TCP_CONSUME=lookup_only ;;
  5.15.*|6.1.*|6.6.*|6.12.*|6.18.*|7.*) export SING_EBPF_TEST_TCP_CONSUME=lookup_and_delete ;;
esac

case "$(uname -r)" in
  6.18.*|7.*) export SING_EBPF_TEST_KERNEL_COUNT=required ;;
esac

# These pinned upstream guests predate SO_MARK retrieval in sock_addr and
# getsockopt in UDP sendmsg. Test rejection, not a generic helper-load skip.
case "$(uname -r)" in
  4.19.*|5.4.*|5.10.*) export SING_EBPF_TEST_CGROUP_MARK=unsupported ;;
  *) export SING_EBPF_TEST_CGROUP_MARK=required ;;
esac

# These controlled guests must execute selected positive and negative
# contracts. A skipped test or empty selection is not compatibility evidence.
run_required() {
  "$1" -test.v -test.run "$2" | tee .kernel-tests/required.log
  if grep -Eq '^[[:space:]]*--- SKIP:' .kernel-tests/required.log ||
      ! grep -q '^--- PASS:' .kernel-tests/required.log; then
    echo 'required kernel tests were skipped or did not execute' >&2
    return 1
  fi
}

# Force veth only inside the dedicated test. Retain the normal netkit
# expectations for the rest of the suite on newer guests.
case "$(uname -r)" in
  5.10.*|5.15.*|6.1.*|6.6.*|6.12.*|6.18.*|7.*)
    run_required .kernel-tests/core.test '^TestTCReplyRouteHandover$'
    run_required .kernel-tests/core.test '^TestTCPrivateUDPMirror(Transition|Footprint)Integration$'
    SING_EBPF_TEST_SHARED_REDIRECT=peer run_required .kernel-tests/runtime.test '^TestTCSharedRedirectIntegration$'
    SING_EBPF_TEST_SHARED_REDIRECT=ordinary run_required .kernel-tests/runtime.test '^TestTCSharedRedirectIntegration$'
    ;;
esac

# These guests explicitly enable inet_diag, unlike arbitrary vendor kernels.
# Exercise real notifications and cookie ownership even on restricted profiles.
run_required .kernel-tests/core.test '^(TestUDPDestroyReaderIntegration|TestReclaimDestroyedUDPSocketIntegration)$'
run_required .kernel-tests/runtime.test '^TestUDPDestroyScheduler.*$'
run_required .kernel-tests/core.test '^TestCgroupBypassMarkCapabilityIntegration$'

case "$(uname -r)" in
  4.19.*)
    export SING_EBPF_KERNEL_PROFILE=legacy419
    run_required .kernel-tests/core.test '^(TestLegacy419CapabilitiesIntegration|TestCgroupNetnsFilterUnsupportedIntegration|TestSharedPacketRewrite.*Integration|TestMapScanBudgetIntegration)$'
    run_required .kernel-tests/runtime.test '^(TestCompatibilityCgroup(TCP|UDP)RoundTrip|TestSharedRewriteRoundTripIntegration|TestSharedRewriteUDPChecksumDeliveryIntegration)$'
    ;;
  5.4.*)
    run_required .kernel-tests/core.test '^(TestCompatibilityObjectsIntegration|TestCgroupProgramMatrixIntegration|TestCgroupNetnsFilterUnsupportedIntegration|TestCgroupUDPFlowCacheDoesNotOverrideUIDBypass|TestCgroupUDPRecoverySweep.*|TestSharedPacketRewrite.*Integration|TestMapScanBudgetIntegration|TestRuntimeInspectionUsesOwnerIDs)$'
    run_required .kernel-tests/runtime.test '^(TestCompatibilityCgroup(TCP|UDP)RoundTrip|TestSharedRewriteRoundTripIntegration|TestSharedRewriteUDPChecksumDeliveryIntegration|TestSharedRewriteClsactReplacementPreservesICMPEchoReplyFilter|TestICMPEchoSharedRewrite.*)$'
    ;;
  6.12.*|6.18.*|7.*)
    export SING_EBPF_TEST_DELIVERY_LINK=netkit
    export SING_EBPF_TEST_DELIVERY_HOOK=netkit
    run_required .kernel-tests/core.test '^(TestTCPAssignment.*|TestLookupAssignment.*)$'
    if [ "${SING_EBPF_TEST_KERNEL_COUNT:-}" = required ]; then
      run_required .kernel-tests/core.test '^TestKernelMapCountIntegration$'
    fi
    run_required .kernel-tests/runtime.test '^TestTCNetkit(Setup|Hook)FallbackIntegration$'
    run_required .kernel-tests/runtime.test '^TestTCIsolatedRoundTripIntegration$/^raw_ip=/^shared=/^ipv6=/^mptcp=false$'
    run_required .kernel-tests/core.test '^TestTCObjectCallSites$'
    .kernel-tests/core.test -test.run '^$' -test.bench '^BenchmarkTCIngress$' -test.benchtime=16384x
    # Require actual traffic, including a denied peer probe. Also compare
    # the same bounded workload in each guest. Timings are evidence, not
    # pass/fail thresholds on a shared CI runner.
    modes=(native gate udp_peer peer)
    case "$(uname -r)" in
      6.18.*|7.*) modes+=(headroom) ;;
    esac
    for mode in "${modes[@]}" denied failed_attach; do
      echo "netkit round trip: $mode"
      SING_EBPF_TEST_NETKIT="$mode" run_required .kernel-tests/runtime.test '^TestTCNetkitDeliveryIntegration$'
    done
    for ((round=0; round<5; round++)); do
      for ((i=0; i<${#modes[@]}; i++)); do
        mode="${modes[(i+round)%${#modes[@]}]}"
        echo "netkit comparison: $mode round=$round"
        if [[ "$mode" != gate && "$mode" != udp_peer && $round -lt 3 ]]; then
          SING_EBPF_TEST_NETKIT="$mode" SING_EBPF_SHARED_LATENCY=1 \
            run_required .kernel-tests/runtime.test '^TestTCSharedRedirect(Latency|Window)Integration$'
        fi
        if [ "$mode" != headroom ]; then
          SING_EBPF_TEST_NETKIT="$mode" SING_EBPF_SHARED_TRANSPORT=1 \
            run_required .kernel-tests/runtime.test '^TestTCSharedTransportIntegration$'
        fi
      done
    done
    # The first datagrams of a flow that arrive together: once with the race
    # forced, and once as a burst of real ones, none of which may be lost.
    run_required .kernel-tests/runtime.test '^TestTCIsolatedUDPUnpublishedDatagramIntegration$'
    SING_EBPF_UDP_STRESS=1 SING_EBPF_UDP_STRESS_BURST=1 SING_EBPF_UDP_STRESS_STRICT=1 SING_EBPF_UDP_STRESS_FLOWS=4000 \
      run_required .kernel-tests/runtime.test '^TestTCIsolatedUDPNewFlowStressIntegration$'
    result=0
    .kernel-tests/core.test -test.v | tee .kernel-tests/core.log || result=$?
    .kernel-tests/runtime.test -test.v | tee .kernel-tests/runtime.log || result=$?
    exit "$result"
    ;;
  *)
    export SING_EBPF_TEST_DELIVERY_LINK=veth
    run_required .kernel-tests/core.test '^(TestTCPAssignment.*|TestLookupAssignment.*)$'
    result=0
    .kernel-tests/core.test -test.v || result=$?
    .kernel-tests/runtime.test -test.v || result=$?
    exit "$result"
    ;;
esac
