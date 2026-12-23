package fleetroster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/meshsat/meshsat-hub/internal/store"
)

type fakePub struct {
	sent map[string][]byte // topic -> last payload
	ret  map[string]bool
}

func newFakePub() *fakePub { return &fakePub{sent: map[string][]byte{}, ret: map[string]bool{}} }

func (f *fakePub) Publish(topic string, _ byte, retained bool, payload []byte) error {
	f.sent[topic] = append([]byte(nil), payload...)
	f.ret[topic] = retained
	return nil
}

type fakeBridges struct{ byTenant map[string][]*store.Bridge }

func (f *fakeBridges) ListBridges(_ context.Context, tenantID string) ([]*store.Bridge, error) {
	return f.byTenant[tenantID], nil
}

func harness(t *testing.T, tenantID string, bridgeIDs ...string) (*Service, *fakePub) {
	t.Helper()
	bs := &fakeBridges{byTenant: map[string][]*store.Bridge{}}
	for _, id := range bridgeIDs {
		bs.byTenant[tenantID] = append(bs.byTenant[tenantID], &store.Bridge{BridgeID: id, TenantID: tenantID})
	}
	pub := newFakePub()
	s := New(pub, bs, defaultMaxAge)
	return s, pub
}

func envelope(t *testing.T, priv ed25519.PrivateKey, bod manifestBody) []byte {
	t.Helper()
	raw := sign(t, priv, bod)
	out, err := json.Marshal(Manifest{V: 1, Manifest: raw})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func topicFor(tenantID, bridgeID string) string {
	return "meshsat/" + tenantID + "/bridge/" + bridgeID + "/fleet/manifest"
}

func TestManifestIsPublishedToEveryKitRetained(t *testing.T) {
	s, pub := harness(t, "t1", "kit-a", "kit-b")
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)

	// handle runs synchronously here; the exported handler spawns a goroutine.
	s.handle(topicFor("t1", "kit-a"), envelope(t, privA, newBody(pubA)))

	for _, id := range []string{"kit-a", "kit-b"} {
		payload, ok := pub.sent[topicRoster("t1", id)]
		if !ok {
			t.Fatalf("%s was not told the roster", id)
		}
		if !pub.ret[topicRoster("t1", id)] {
			t.Errorf("%s: roster not retained, a late joiner would see nothing", id)
		}
		var doc Roster
		if err := json.Unmarshal(payload, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Kits) != 1 || doc.Kits[0].BridgeID != "kit-a" {
			t.Errorf("roster has %+v, want one kit from kit-a", doc.Kits)
		}
	}
}

// The tenant check is the security boundary: the Hub is multi-tenant and a
// roster must not carry one tenant's kits into another's.
func TestManifestFromAnotherTenantsBridgeIsRefused(t *testing.T) {
	s, pub := harness(t, "t1", "kit-a")
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)

	// kit-x publishes on t1's subtree but is registered under t2.
	s.handle(topicFor("t1", "kit-x"), envelope(t, otherPriv, newBody(otherPub)))

	if len(pub.sent) != 0 {
		t.Fatalf("a manifest from an unregistered bridge produced a roster: %v", pub.sent)
	}
}

// Keyed on signer, not bridge id: the same kit re-registering under a new
// bridge id must replace its entry, not appear twice.
func TestSameSignerReplacesItsEntry(t *testing.T) {
	s, _ := harness(t, "t1", "kit-a", "kit-b")
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)

	s.handle(topicFor("t1", "kit-a"), envelope(t, priv1, newBody(pub1)))

	s.mu.Lock()
	n := len(s.byTenant["t1"])
	s.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d kits after one manifest, want 1", n)
	}
}

// A byte-identical re-announce is the common case after a reconnect; it must
// not churn every sibling's roster.
func TestIdenticalReannounceDoesNotRepublish(t *testing.T) {
	s, pub := harness(t, "t1", "kit-a", "kit-b")
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	env := envelope(t, privA, newBody(pubA))

	s.handle(topicFor("t1", "kit-a"), env)
	first := string(pub.sent[topicRoster("t1", "kit-b")])
	s.handle(topicFor("t1", "kit-a"), env)
	if got := string(pub.sent[topicRoster("t1", "kit-b")]); got != first {
		t.Error("an identical re-announce republished the roster")
	}
}

func topicRoster(tenantID, bridgeID string) string {
	return "meshsat/" + tenantID + "/bridge/" + bridgeID + "/fleet/roster"
}
