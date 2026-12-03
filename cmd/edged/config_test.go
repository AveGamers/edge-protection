package main

import (
	"strings"
	"testing"
)

func TestDefaultRouteIface(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wg0\t0000190A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"enp1s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	if got := defaultRouteIface(strings.NewReader(route)); got != "enp1s0" {
		t.Fatalf("got %q", got)
	}
	if got := defaultRouteIface(strings.NewReader("Iface\tDestination\n")); got != "" {
		t.Fatalf("no default route: got %q", got)
	}
}
