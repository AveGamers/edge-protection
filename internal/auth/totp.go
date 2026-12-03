package auth

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/png"
	"strings"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTPIssuer names the account in an authenticator app. Kept generic so a
// customer's rebrand does not force a re-enrollment.
const TOTPIssuer = "Edge Protection"

// TOTPEnrollment is what a user needs to add the second factor to their
// authenticator app: the shared secret and a QR code to scan.
// TOTPEnrollment is serialised straight to the API client, so the JSON tags are
// part of the contract — without them Go would emit "Secret"/"QRCodePNG"/"URI",
// which the web client does not read, and enrollment shows a blank QR.
type TOTPEnrollment struct {
	// Secret is the base32 shared secret. Show it once, for manual entry, then
	// never again — it is as sensitive as a password.
	Secret string `json:"secret"`

	// QRCodePNG is a data: URI of the enrollment QR code, ready to drop into
	// an <img src>.
	QRCodePNG string `json:"qrCode"`

	// URI is the otpauth:// URL the QR encodes, for clients that prefer it.
	URI string `json:"uri"`
}

// GenerateTOTP creates a new TOTP secret for a user and renders its QR code.
func GenerateTOTP(username string) (*TOTPEnrollment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      TOTPIssuer,
		AccountName: username,
	})
	if err != nil {
		return nil, fmt.Errorf("auth: generating TOTP secret: %w", err)
	}

	img, err := key.Image(220, 220)
	if err != nil {
		return nil, fmt.Errorf("auth: rendering TOTP QR: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("auth: encoding TOTP QR: %w", err)
	}

	return &TOTPEnrollment{
		Secret:    key.Secret(),
		URI:       key.URL(),
		QRCodePNG: "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
	}, nil
}

// VerifyTOTP checks a six-digit code against a secret.
//
// It allows a one-step skew in each direction. Phone clocks drift and a user
// may enter a code just as it rolls over; a ±30s window makes the difference
// between "works" and "works most of the time" without meaningfully widening
// the attack surface.
func VerifyTOTP(code, secret string) bool {
	// Exactly six ASCII digits: the OTP library trims whitespace, which would
	// let padded variants of one code past the replay cache.
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return false
	}
	valid, err := totp.ValidateCustom(code, secret, timeNow(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return false
	}
	return valid
}
