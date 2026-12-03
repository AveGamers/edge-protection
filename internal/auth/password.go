// Package auth handles who may touch the control plane.
//
// The web interface faces the public internet, so this is the boundary that
// keeps a scanner or a stolen link from reconfiguring the firewall. Three
// things live here: how passwords are stored, how a second factor is verified,
// and how a logged-in session is tracked. Each is deliberately conservative —
// this is the part of the product where "clever" is a liability.
//
// Providers (local password, e-mail link, OIDC) are switchable by config;
// local is implemented first because it depends on nothing external and is the
// safe default for a fresh install.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/argon2"
)

// MinPasswordLen is the shortest password the control plane accepts. Enforced
// everywhere a password is set — first-login change, admin reset, new account —
// so the rule cannot be sidestepped by picking a different entry point.
const MinPasswordLen = 12

// Argon2id parameters.
//
// Tuned for a control-plane login, not a high-throughput service: a login
// happens rarely, so it can afford to be expensive. These values cost roughly
// 60 ms per hash on the edge's 2 vCPU — slow enough to make offline cracking
// painful, fast enough that a human does not notice. The memory cost is what
// actually defeats GPU attacks, so it is not skimped.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// argonSlots caps concurrent Argon2id runs. Each one allocates argonMemory, so
// without a cap a burst of parallel logins exhausts RAM.
var argonSlots = make(chan struct{}, 4)

func argonKey(password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
}

// HashPassword returns an encoded Argon2id hash, salt and parameters included,
// in the standard PHC string format so a future parameter change stays
// backward compatible.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("auth: refusing to hash an empty password")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: reading salt: %w", err)
	}
	key := argonKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	// PHC format: $argon2id$v=19$m=...,t=...,p=...$salt$hash
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// GeneratePassword makes a strong, human-transcribable one-time password. The
// alphabet omits look-alike characters (0/O, 1/l/I) so it can be read off a
// screen and typed without ambiguity — the same value shown once when an admin
// creates an account or resets a password.
func GeneratePassword() (string, error) {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const length = 20 // ~118 bits over this alphabet; a one-time value, so generous

	buf := make([]byte, length)
	max := big.NewInt(int64(len(alphabet)))
	for i := range buf {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		buf[i] = alphabet[n.Int64()]
	}
	return string(buf), nil
}

// VerifyPassword reports whether password matches the encoded hash.
//
// The comparison is constant-time. A timing side-channel on a password check
// is a real, exploited attack, and the cost of avoiding it is nil.
func VerifyPassword(password, encoded string) (bool, error) {
	p, salt, hash, err := decodeHash(encoded)
	if err != nil {
		return false, err
	}
	computed := argonKey(password, salt, p.time, p.memory, p.threads, uint32(len(hash)))
	return subtle.ConstantTimeCompare(hash, computed) == 1, nil
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func decodeHash(encoded string) (argonParams, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	// ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash]
	if len(parts) != 6 || parts[1] != "argon2id" {
		return argonParams{}, nil, nil, errors.New("auth: not an argon2id hash")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: bad hash version: %w", err)
	}
	if version != argon2.Version {
		return argonParams{}, nil, nil, fmt.Errorf("auth: unsupported argon2 version %d", version)
	}

	var p argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: bad hash parameters: %w", err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: bad salt: %w", err)
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: bad hash: %w", err)
	}
	return p, salt, hash, nil
}
