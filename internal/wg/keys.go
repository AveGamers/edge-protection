package wg

import (
	"fmt"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// KeyPair is a freshly generated WireGuard key pair.
//
// Both halves are here because the caller has to install the private key
// somewhere and hand the public key to the peer. That is the one moment a
// private key legitimately exists outside the kernel — so the caller is
// responsible for writing it with 0600 and never logging it, and this type
// exists only long enough to hand it over.
type KeyPair struct {
	// Private is the base64 WireGuard private key. Treat it like a password.
	Private string
	// Public is the base64 public key, safe to share.
	Public string
}

// GenerateKeyPair creates a new WireGuard key pair.
func GenerateKeyPair() (KeyPair, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return KeyPair{}, fmt.Errorf("wg: generating key: %w", err)
	}
	return KeyPair{
		Private: priv.String(),
		Public:  priv.PublicKey().String(),
	}, nil
}

// GeneratePresharedKey creates a preshared key, the optional symmetric key that
// adds a post-quantum-resistant layer on top of a peer.
func GeneratePresharedKey() (string, error) {
	k, err := wgtypes.GenerateKey()
	if err != nil {
		return "", fmt.Errorf("wg: generating preshared key: %w", err)
	}
	return k.String(), nil
}

// PublicKeyFor derives the public key from a private key, without touching the
// kernel — useful for showing which public key a stored private key implies.
func PublicKeyFor(privateKey string) (string, error) {
	k, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return "", fmt.Errorf("wg: parsing private key: %w", err)
	}
	return k.PublicKey().String(), nil
}

// prefixFromIPNet converts a net.IP + mask into a netip.Prefix.
func prefixFromIPNet(ip net.IP, mask net.IPMask) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones), true
}
