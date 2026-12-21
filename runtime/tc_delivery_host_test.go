//go:build with_ebpf && (linux || android)

package runtime

import "testing"

func TestIsTCDeliveryInterface(t *testing.T) {
	redirectName, deliveryName, err := nextTCDeliveryNames()
	if err != nil {
		t.Skipf("generate names: %v", err)
	}
	for name, want := range map[string]bool{
		redirectName: true,
		// The private end is never in the host's namespace.
		deliveryName:  false,
		"":            false,
		"sbt":         false,
		"sbt0":        false,
		"sbtunnel0":   false,
		"sbt0123456g": false,
		"eth0":        false,
	} {
		if got := IsTCDeliveryInterface(name); got != want {
			t.Errorf("IsTCDeliveryInterface(%q) = %v, want %v", name, got, want)
		}
	}
}
