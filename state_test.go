package mls

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func restoreState(t *testing.T, g *Group) *Group {
	t.Helper()
	b, e := g.MarshalState()
	if e != nil {
		t.Fatal(e)
	}
	out, e := UnmarshalGroupState(b, StateHooks{PSK: g.client.PSK, ExternalProposal: g.client.ExternalProposal, SameIdentity: g.client.SameIdentity, ValidateCredential: g.client.ValidateCredential})
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func TestPrivateStateRatchetsAndSkippedKeys(t *testing.T) {
	a, b, _ := threeMember(t)
	var messages []*Message
	for _, text := range []string{"zero", "one", "two"} {
		m, e := a.Protect(nil, []byte(text))
		if e != nil {
			t.Fatal(e)
		}
		messages = append(messages, send(t, m))
	}
	if _, e := b.Unprotect(messages[2]); e != nil {
		t.Fatal(e)
	}
	b = restoreState(t, b)
	if _, e := b.Unprotect(messages[2]); !errors.Is(e, ErrConsumed) {
		t.Fatal(e)
	}
	for _, m := range messages[:2] {
		if _, e := b.Unprotect(m); e != nil {
			t.Fatal(e)
		}
	}
	b = restoreState(t, b)
	if _, e := b.Unprotect(messages[0]); !errors.Is(e, ErrConsumed) {
		t.Fatal(e)
	}
	a = restoreState(t, a)
	m, e := a.Protect(nil, []byte("three"))
	if e != nil {
		t.Fatal(e)
	}
	content, e := b.Unprotect(send(t, m))
	if e != nil || string(content.Content.ApplicationData) != "three" {
		t.Fatal(content, e)
	}
}
func TestPrivateStateStagedUpdateKeysAndProposals(t *testing.T) {
	a, b, c := threeMember(t)
	first := stageUpdate(t, a, b)
	_ = first
	leaf, enc, sig := rotate(t, b)
	m, e := b.ProposeUpdateKeys(leaf, enc, sig)
	if e != nil {
		t.Fatal(e)
	}
	handle(t, a, m)
	a, b, c = restoreState(t, a), restoreState(t, b), restoreState(t, c)
	if len(b.updates) != 2 || len(a.proposals) != 2 {
		t.Fatal("lost staged updates")
	}
	next, commit, _, e := a.Commit(nil)
	if e != nil {
		t.Fatal(e)
	}
	joined, _, e := b.Handle(send(t, commit))
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(joined.EpochAuthenticator(), next.EpochAuthenticator()) || !bytes.Equal(joined.Tree.Leaf(b.Index).SignatureKey, leaf.SignatureKey) {
		t.Fatal("restored rotation failed")
	}
	restoreState(t, joined)
}
func TestPrivateStateUnsupportedAndMalformed(t *testing.T) {
	a, b, _ := threeMember(t)
	a.prior = b
	if _, e := a.MarshalState(); !errors.Is(e, ErrUnsupportedState) {
		t.Fatal(e)
	}
	a.prior = nil
	a.resumed = &PreSharedKeyID{}
	if _, e := a.MarshalState(); !errors.Is(e, ErrUnsupportedState) {
		t.Fatal(e)
	}
	a.resumed = nil
	a.reinit = &Reinit{}
	if _, e := a.MarshalState(); !errors.Is(e, ErrUnsupportedState) {
		t.Fatal(e)
	}
	a.reinit = nil
	raw, e := a.MarshalState()
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"generation", "schedule", "key", "coverage", "field", "format"} {
		t.Run(kind, func(t *testing.T) {
			var d privateGroup
			if e := json.Unmarshal(raw, &d); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "generation":
				d.Ratchets[a.Index] = privateLeafRatchets{Application: privateRatchet{Secret: make([]byte, 32), Generation: ^uint32(0)}}
			case "schedule":
				d.Schedule.ExporterSecret[0] ^= 1
			case "key":
				d.SignaturePriv[0] ^= 1
			case "coverage":
				d.TreeSecrets = map[NodeIndex][]byte{}
			case "format":
				d.Format = 2
			}
			bad, e := json.Marshal(d)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "field" {
				bad = append(bad[:len(bad)-1], []byte(`,"Unknown":1}`)...)
			}
			if _, e := UnmarshalGroupState(bad, StateHooks{}); e == nil {
				t.Fatal("accepted invalid state")
			}
		})
	}
	if _, e := UnmarshalGroupState(make([]byte, MaxGroupStateSize+1), StateHooks{}); !errors.Is(e, ErrStateTooLarge) {
		t.Fatal(e)
	}
}
func TestPrivateStateHooksRevalidated(t *testing.T) {
	a, _, _ := threeMember(t)
	raw, e := a.MarshalState()
	if e != nil {
		t.Fatal(e)
	}
	denied := errors.New("credential denied on restore")
	if _, e := UnmarshalGroupState(raw, StateHooks{ValidateCredential: func(*Credential, SignaturePublicKey) error { return denied }}); !errors.Is(e, denied) {
		t.Fatal(e)
	}
}

func TestPrivateStateExternalProposalsAndPolicy(t *testing.T) {
	f := newReplayFixture(t)
	f.g1.client.ExternalProposal = func(*AuthenticatedContent) error { return nil }
	handle(t, f.g1, f.remove)
	handle(t, f.g1, f.add)
	raw, e := f.g1.MarshalState()
	if e != nil {
		t.Fatal(e)
	}
	restored, e := UnmarshalGroupState(raw, StateHooks{ExternalProposal: func(*AuthenticatedContent) error { return nil }})
	if e != nil || len(restored.proposals) != 2 {
		t.Fatal(restored, e)
	}
	if _, e := UnmarshalGroupState(raw, StateHooks{}); !errors.Is(e, ErrExternalProposal) {
		t.Fatal(e)
	}
	var d privateGroup
	if e := json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	for ref, b := range d.Proposals {
		p := new(AuthenticatedContent)
		if e := Unmarshal(b, p); e != nil {
			t.Fatal(e)
		}
		p.Auth.Signature[0] ^= 1
		bad, e := Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		newRef, e := p.Ref(f.g1.CipherSuite)
		if e != nil {
			t.Fatal(e)
		}
		delete(d.Proposals, ref)
		d.Proposals[hex.EncodeToString(newRef)] = bad
		break
	}
	bad, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := UnmarshalGroupState(bad, StateHooks{ExternalProposal: func(*AuthenticatedContent) error { return nil }}); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
}
func TestPrivateStatePendingCredentialRevalidation(t *testing.T) {
	a, _, _ := threeMember(t)
	joiner := newTestClient(t, a.CipherSuite, "pending-joiner")
	p, e := a.Propose(&Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *joiner.KeyPackage}})
	if e != nil {
		t.Fatal(e)
	}
	_ = p
	raw, e := a.MarshalState()
	if e != nil {
		t.Fatal(e)
	}
	denied := errors.New("pending credential denied")
	if _, e := UnmarshalGroupState(raw, StateHooks{ValidateCredential: func(c *Credential, _ SignaturePublicKey) error {
		if string(c.Identity) == "pending-joiner" {
			return denied
		}
		return nil
	}}); !errors.Is(e, denied) {
		t.Fatal(e)
	}
}

func TestPrivateStateConsumedInitPriv(t *testing.T) {
	a, b, _ := threeMember(t)
	b.client.InitPriv = nil
	restored := restoreState(t, b)
	if len(restored.client.InitPriv) != 0 {
		t.Fatalf("restored InitPriv = %x, want empty", restored.client.InitPriv)
	}
	// Verify restored group still decrypts messages from a.
	m, err := a.Protect(nil, []byte("after-consume"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := restored.Unprotect(send(t, m))
	if err != nil || string(c.Content.ApplicationData) != "after-consume" {
		t.Fatalf("Unprotect = (%v, %v), want after-consume", c, err)
	}
	// Non-empty bogus InitPriv must still be rejected.
	raw, err := b.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	var d privateGroup
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	d.Client.InitPriv = []byte{1, 2, 3}
	bad, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalGroupState(bad, StateHooks{}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("bogus InitPriv: err = %v, want ErrInvalidState", err)
	}
}

func TestPrivateStateJoinerAndWelcomeSecretLength(t *testing.T) {
	a, _, _ := threeMember(t)
	raw, err := a.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"joiner", "welcome"} {
		t.Run(field, func(t *testing.T) {
			var d privateGroup
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
			switch field {
			case "joiner":
				d.Schedule.JoinerSecret = []byte{1, 2, 3}
			case "welcome":
				d.Schedule.WelcomeSecret = []byte{1, 2, 3}
			}
			bad, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := UnmarshalGroupState(bad, StateHooks{}); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("bad %s secret length: err = %v, want ErrInvalidState", field, err)
			}
		})
	}
}

func TestPrivateStateMaxSenderProposals(t *testing.T) {
	a, _, _ := threeMember(t)
	// Stage maxSenderProposals valid proposals from a.
	for i := range maxSenderProposals {
		joiner := newTestClient(t, a.CipherSuite, "p"+string(rune('0'+i%10)))
		if _, err := a.Propose(&Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *joiner.KeyPackage}}); err != nil {
			t.Fatalf("proposal %d: %v", i, err)
		}
	}
	// Round-tripping at the limit succeeds.
	restored := restoreState(t, a)
	if len(restored.proposals) != maxSenderProposals {
		t.Fatalf("restored %d proposals, want %d", len(restored.proposals), maxSenderProposals)
	}
	// Inject one more valid signed proposal from the same sender into the encoded state.
	raw, err := a.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	// Create an extra proposal on a fresh copy of a with empty proposals map.
	extraJoiner := newTestClient(t, a.CipherSuite, "overflow")
	extraGroup := *a
	extraGroup.proposals = make(map[string]*AuthenticatedContent)
	if _, err := extraGroup.Propose(&Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *extraJoiner.KeyPackage}}); err != nil {
		t.Fatal(err)
	}
	var d privateGroup
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	for ref, p := range extraGroup.proposals {
		b, err := Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		d.Proposals[ref] = b
	}
	bad, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalGroupState(bad, StateHooks{}); !errors.Is(err, ErrStateTooLarge) {
		t.Fatalf("exceeded maxSenderProposals: err = %v, want ErrStateTooLarge", err)
	}
}
