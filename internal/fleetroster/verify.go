package fleetroster

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// The manifest wire format is owned by the bridge (internal/federation in the
// kit firmware). The Hub cannot import it: the bridge's module is named
// "meshsat", which is not a publishable path, and the Hub has no dependency on
// kit code. So the shape is restated here.
//
// Restating it is a hazard, so the rules are not restated loosely: the JSON
// tags and the field order match the bridge's manifestBody exactly, because
// the signature covers json.Marshal of that struct. A single differing tag —
// or a reordered field, since Go emits struct fields in declaration order —
// changes the signed bytes and every manifest fails verification for a reason
// that looks like a broken key.
//
// If the bridge's manifestBody changes, this must change with it. The wire
// version below is the guard: a manifest claiming a protocol this file does
// not know is refused rather than half-parsed.

// protocolVersion is the manifest version this file understands, matching the
// bridge's federation.ProtocolVersion.
const protocolVersion = 1

// defaultMaxAge mirrors the bridge's federation.DefaultMaxAge. Age is checked
// symmetrically: a manifest stamped in the future is as suspect as an old one.
const defaultMaxAge = 10 * time.Minute

// manifestBody is the signed portion. Field order is load-bearing.
type manifestBody struct {
	Protocol        int      `json:"protocol"`
	SignerID        string   `json:"signer_id"`
	RoutingIdentity string   `json:"routing_identity,omitempty"`
	Alias           string   `json:"alias,omitempty"`
	Bearers         []Bearer `json:"bearers"`
	Timestamp       int64    `json:"timestamp_unix"`
	Nonce           string   `json:"nonce"`
}

// Bearer is one addressable transport a kit offers, as the kit declared it.
// The Hub does not route by these; it carries them so a sibling can.
type Bearer struct {
	Type        string                 `json:"type"`
	InterfaceID string                 `json:"interface_id,omitempty"`
	Address     string                 `json:"address,omitempty"`
	Cost        float64                `json:"cost,omitempty"`
	MTU         int                    `json:"mtu,omitempty"`
	Extras      map[string]interface{} `json:"extras,omitempty"`
}

// capabilityManifest is the full wire object: a signed body plus the signature
// that wraps it. The signature is not part of the signed bytes.
type capabilityManifest struct {
	manifestBody
	Signature string `json:"signature"`
}

// signedBytes returns the exact byte slice the signature covers: json.Marshal
// of the body alone, re-encoded so field order and escaping match what the
// signing kit produced.
func (m *capabilityManifest) signedBytes() ([]byte, error) {
	return json.Marshal(m.manifestBody)
}

// verify checks the protocol version, the replay-defence fields and the
// signature, in that order, against now.
//
// It answers only "were these bytes signed by the key they name". Whether that
// key may appear in this tenant's fleet is a separate question, answered by the
// bridge-registration check in handle.
func (m *capabilityManifest) verify(now time.Time, maxAge time.Duration) (signerID string, err error) {
	if m == nil {
		return "", fmt.Errorf("nil manifest")
	}
	if m.Protocol != protocolVersion {
		return "", fmt.Errorf("unsupported protocol %d", m.Protocol)
	}
	if m.SignerID == "" {
		return "", fmt.Errorf("empty signer_id")
	}
	if m.Nonce == "" {
		return "", fmt.Errorf("empty nonce")
	}
	pub, err := hex.DecodeString(m.SignerID)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid signer_id encoding")
	}
	sig, err := hex.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("invalid signature encoding")
	}
	body, err := m.signedBytes()
	if err != nil {
		return "", fmt.Errorf("re-marshal body failed")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), body, sig) {
		return "", fmt.Errorf("ed25519 verify failed")
	}
	age := now.Sub(time.Unix(m.Timestamp, 0))
	if age < 0 {
		age = -age
	}
	if age > maxAge {
		return "", fmt.Errorf("stale manifest, age %s exceeds %s", age.Round(time.Second), maxAge)
	}
	return m.SignerID, nil
}
