package api

import (
	"testing"

	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/wg"
)

func TestTunnelsWith(t *testing.T) {
	base := []registry.Tunnel{{Interface: "wg0", ListenPort: 51820, PublicKey: "pub"}, {Interface: "wg1", ListenPort: 51821}}

	got := tunnelsWith(base, "wg0", 51900, false)
	if len(got) != 2 || got[0].ListenPort != 51900 || got[0].PublicKey != "pub" {
		t.Errorf("update kept wrong state: %+v", got)
	}
	got = tunnelsWith(base, "wg2", 51822, false)
	if len(got) != 3 || got[2] != (registry.Tunnel{Interface: "wg2", ListenPort: 51822}) {
		t.Errorf("new tunnel not added: %+v", got)
	}
	if got = tunnelsWith(base, "wg1", 0, true); len(got) != 1 || got[0].Interface != "wg0" {
		t.Errorf("removed tunnel kept: %+v", got)
	}
	if got = tunnelsWith(base, "wg1", 0, false); len(got) != 2 || got[1].ListenPort != 51821 {
		t.Errorf("config without ListenPort dropped the recorded port: %+v", got)
	}
	if base[0].ListenPort != 51820 {
		t.Error("input slice was modified")
	}
}

func TestListenPortUsesTheWireGuardParser(t *testing.T) {
	const key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	p, err := wg.ListenPort("[Interface]\nPrivateKey = " + key + "\nListenPort = 51820\nListenPort = +51830\n")
	if err != nil || p != 51830 {
		t.Errorf("ListenPort = %d, %v; want the last [Interface] value 51830", p, err)
	}
}
