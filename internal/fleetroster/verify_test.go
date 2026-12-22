package fleetroster

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// sign produces a manifest the way a kit does: marshal the body, sign it,
// store the signature hex. The signed bytes are the contract, so this helper
// is deliberately the same three steps the bridge takes.
func sign(t *testing.T, priv ed25519.PrivateKey, body manifestBody) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	m := struct {
		manifestBody
		Signature string `json:"signature"`
	}{manifestBody: body, Signature: hex.EncodeToString(ed25519.Sign(priv, raw))}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newBody(pub ed25519.PublicKey) manifestBody {
	return manifestBody{
		Protocol:  protocolVersion,
		SignerID:  hex.EncodeToString(pub),
		Alias:     "kit-a",
		Bearers:   []Bearer{{Type: "mesh", Address: "0", Cost: 0, MTU: 200}},
		Timestamp: time.Now().Unix(),
		Nonce:     "deadbeef",
	}
}

func TestVerifyAcceptsAKitManifest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := sign(t, priv, newBody(pub))

	var m capabilityManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	got, err := m.verify(time.Now(), defaultMaxAge)
	if err != nil {
		t.Fatalf("a freshly signed manifest was refused: %v", err)
	}
	if got != hex.EncodeToString(pub) {
		t.Errorf("signer %q, want %q", got, hex.EncodeToString(pub))
	}
}

// The signed bytes are json.Marshal of the body, so a field added to the
// struct changes them. This is the failure mode that looks like a bad key.
func TestVerifyRejectsATamperedBody(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := newBody(pub)
	raw := sign(t, priv, body)

	var m capabilityManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.Alias = "someone-else"
	if _, err := m.verify(time.Now(), defaultMaxAge); err == nil {
		t.Fatal("a renamed manifest still verified")
	} else if !strings.Contains(err.Error(), "ed25519") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

func TestVerifyRejectsStaleAndFutureManifests(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	past := newBody(pub)
	past.Timestamp = time.Now().Add(-defaultMaxAge - time.Minute).Unix()
	future := newBody(pub)
	future.Timestamp = time.Now().Add(defaultMaxAge + time.Minute).Unix()

	for name, body := range map[string]manifestBody{"stale": past, "future": future} {
		var m capabilityManifest
		if err := json.Unmarshal(sign(t, priv, body), &m); err != nil {
			t.Fatal(err)
		}
		if _, err := m.verify(time.Now(), defaultMaxAge); err == nil {
			t.Errorf("a %s manifest verified", name)
		}
	}
}

func TestVerifyRejectsUnsupportedProtocol(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := newBody(pub)
	body.Protocol = 2
	var m capabilityManifest
	if err := json.Unmarshal(sign(t, priv, body), &m); err != nil {
		t.Fatal(err)
	}
	if _, err := m.verify(time.Now(), defaultMaxAge); err == nil {
		t.Fatal("protocol 2 verified")
	}
}
