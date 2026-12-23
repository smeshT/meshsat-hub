// Package fleetroster keeps the Hub's view of every kit's capability manifest
// and tells each kit about its siblings.
//
// Federation between bridges is pairwise. Bridging n kits that way needs
// n(n-1)/2 manifest exchanges, and even then no kit knows the shape of the
// fleet: it knows only the kits it happened to exchange with. Routing one
// manifest per kit through the Hub turns that into n publishes, and gives
// every kit the same answer.
//
// The Hub is the right place for it because it already holds the roster —
// bridge registration, health, retention — and already carries the topic
// subtree each kit publishes on. This package adds one kind to it.
//
// Trust: a manifest is self-authenticating (ed25519 over its own body), so
// verification proves the bytes were signed by the key they name. It proves
// nothing about whether that key belongs here. That is the tenant check, and
// it is not optional: the Hub is multi-tenant, and a roster crossing tenants
// is a disclosure bug, not a convenience one.
package fleetroster

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/meshsat/meshsat-hub/internal/bus"
	hubmqtt "github.com/meshsat/meshsat-hub/internal/mqtt"
	"github.com/meshsat/meshsat-hub/internal/store"
)

// RosterVersion is the wire version of the roster document. A kit that does
// not know this number must ignore the roster rather than guess at its shape.
const RosterVersion = 1

// Roster is what the Hub publishes to every kit of a tenant: the manifests it
// has accepted, by signer. It is one document rather than one message per
// sibling so a kit gets a consistent snapshot — half a roster is worse than
// none, because a kit would reconcile routes against it.
type Roster struct {
	V int `json:"v"`
	// TenantID is echoed so a kit can refuse a roster that arrived on the
	// wrong subtree, which would mean a broker policy bug rather than a
	// Hub mistake.
	TenantID string `json:"tenant_id"`
	// Updated is when this roster was assembled, in Unix seconds.
	Updated int64 `json:"updated"`
	// Kits is one entry per accepted manifest.
	Kits []Kit `json:"kits"`
}

// Kit is one sibling as the Hub understands it.
type Kit struct {
	// BridgeID is the Hub's own id for the kit, from the topic it published
	// on. It is the Hub's routing name, not the kit's identity.
	BridgeID string `json:"bridge_id"`
	// Manifest is the signed manifest, unchanged. The Hub does not rewrite
	// it: every kit verifies it against its own SignerID, so the Hub stays
	// out of the trust path and cannot forge a sibling.
	Manifest json.RawMessage `json:"manifest"`
	// ReceivedAt is when the Hub accepted it, Unix seconds.
	ReceivedAt int64 `json:"received_at"`
}

// Bridges lists a tenant's bridges. The roster is published to exactly these,
// so a kit that is not registered cannot receive one.
type Bridges interface {
	ListBridges(ctx context.Context, tenantID string) ([]*store.Bridge, error)
}

// Publisher is the bus, narrowed to what this package needs.
type Publisher interface {
	Publish(topic string, qos byte, retained bool, payload []byte) error
}

// Service holds the accepted manifests and republishes the roster.
type Service struct {
	pub     Publisher
	bridges Bridges
	now     func() time.Time

	mu sync.Mutex
	// byTenant is tenant -> signer id -> Kit. Keyed on the manifest's
	// SignerID, not the bridge id: a kit that re-registers under a new
	// bridge id still has one identity, and its manifest should replace the
	// old entry rather than appear twice.
	byTenant map[string]map[string]Kit
	// maxAge bounds how stale an accepted manifest may be.
	maxAge time.Duration
}

// New returns a roster service. maxAge is how old a manifest may be stamped
// when it arrives; federation.DefaultMaxAge is the usual answer.
func New(pub Publisher, bridges Bridges, maxAge time.Duration) *Service {
	if maxAge <= 0 {
		maxAge = defaultMaxAge
	}
	return &Service{
		pub:      pub,
		bridges:  bridges,
		now:      time.Now,
		byTenant: make(map[string]map[string]Kit),
		maxAge:   maxAge,
	}
}

// Manifest is the payload a kit publishes: {"v":1,"manifest":{...}} so the
// envelope can grow without changing what a manifest is.
type Manifest struct {
	V        int             `json:"v"`
	Manifest json.RawMessage `json:"manifest"`
}

// HandleManifest is the bus handler for fleet/manifest. It runs off the bus
// goroutine because it reads the store and publishes.
func (s *Service) HandleManifest(topic string, payload []byte) {
	go s.handle(topic, payload)
}

func (s *Service) handle(topic string, payload []byte) {
	tenantID, bridgeID, ok := hubmqtt.ParseFleetManifestTopic(topic)
	if !ok {
		return
	}
	var env Manifest
	if err := json.Unmarshal(payload, &env); err != nil {
		slog.Warn("fleet: manifest envelope unreadable", "tenant", tenantID, "bridge", bridgeID, "error", err)
		return
	}
	if env.V != 1 || len(env.Manifest) == 0 {
		slog.Warn("fleet: manifest envelope unsupported", "tenant", tenantID, "bridge", bridgeID, "v", env.V)
		return
	}
	// Verify the crypto here, and only the crypto. Whether this signer
	// belongs to this tenant is the next step, and it is a different
	// question with a different answer.
	var m capabilityManifest
	if err := json.Unmarshal(env.Manifest, &m); err != nil {
		slog.Warn("fleet: manifest unreadable", "tenant", tenantID, "bridge", bridgeID, "error", err)
		return
	}
	signerID, err := m.verify(s.now(), s.maxAge)
	if err != nil {
		slog.Warn("fleet: manifest refused", "tenant", tenantID, "bridge", bridgeID, "reason", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The topic's tenant must actually own this bridge, or a kit registered
	// in one tenant could publish into another's subtree and be believed.
	bs, err := s.bridges.ListBridges(ctx, tenantID)
	if err != nil {
		slog.Warn("fleet: tenant's bridges unreadable, manifest not accepted", "tenant", tenantID, "error", err)
		return
	}
	found := false
	for _, b := range bs {
		if b != nil && b.BridgeID == bridgeID {
			found = true
			break
		}
	}
	if !found {
		slog.Warn("fleet: manifest from a bridge not in this tenant, refused", "tenant", tenantID, "bridge", bridgeID)
		return
	}

	s.mu.Lock()
	if s.byTenant[tenantID] == nil {
		s.byTenant[tenantID] = make(map[string]Kit)
	}
	prev, had := s.byTenant[tenantID][signerID]
	// A byte-identical manifest adds nothing; skip the republish so a kit
	// that reconnects and re-announces does not churn every sibling.
	if had && string(prev.Manifest) == string(env.Manifest) && prev.BridgeID == bridgeID {
		s.mu.Unlock()
		return
	}
	s.byTenant[tenantID][signerID] = Kit{
		BridgeID:   bridgeID,
		Manifest:   append(json.RawMessage(nil), env.Manifest...),
		ReceivedAt: s.now().Unix(),
	}
	doc := s.rosterLocked(tenantID)
	s.mu.Unlock()

	s.publish(ctx, tenantID, doc)
	slog.Info("fleet: manifest accepted", "tenant", tenantID, "bridge", bridgeID,
		"alias", m.Alias, "signer", shortSigner(signerID), "kits", len(doc.Kits))
}

// rosterLocked assembles the document. Caller holds s.mu.
func (s *Service) rosterLocked(tenantID string) Roster {
	kits := make([]Kit, 0, len(s.byTenant[tenantID]))
	for _, k := range s.byTenant[tenantID] {
		kits = append(kits, k)
	}
	return Roster{V: RosterVersion, TenantID: tenantID, Updated: s.now().Unix(), Kits: kits}
}

// publish sends the roster to every bridge of the tenant, retained so a kit
// that connects later reads the current fleet without waiting for its
// siblings to announce again.
func (s *Service) publish(ctx context.Context, tenantID string, doc Roster) {
	bs, err := s.bridges.ListBridges(ctx, tenantID)
	if err != nil {
		slog.Warn("fleet: roster not published, bridges unreadable", "tenant", tenantID, "error", err)
		return
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		slog.Warn("fleet: roster not marshalled", "tenant", tenantID, "error", err)
		return
	}
	for _, b := range bs {
		if b == nil || b.BridgeID == "" {
			continue
		}
		if err := s.pub.Publish(hubmqtt.TopicFleetRosterFor(tenantID, b.BridgeID), 1, true, payload); err != nil {
			slog.Warn("fleet: roster not sent to a kit", "tenant", tenantID, "bridge", b.BridgeID, "error", err)
		}
	}
}

func shortSigner(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

// Attach subscribes this replica to every kit's manifest topic. Every replica
// subscribes so the accepted set is complete wherever a kit happens to land,
// and the publish is retained, so the roster a kit reads is whichever replica
// wrote it last.
func (s *Service) Attach(sub Subscriber) error {
	for _, f := range hubmqtt.FleetManifestFilters() {
		if err := sub.Subscribe(f, 1, bus.MessageHandler(s.HandleManifest)); err != nil {
			return err
		}
	}
	return nil
}

// Subscriber is the bus, narrowed to subscribing.
type Subscriber interface {
	Subscribe(filter string, qos byte, handler bus.MessageHandler) error
}
