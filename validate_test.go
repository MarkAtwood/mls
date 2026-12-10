package mls

import (
	"errors"
	"testing"
	"time"
)

func TestValidateKeyPackage(t *testing.T) {
	cs := testSuite()
	c := newTestClient(t, cs, "alice")
	if err := c.KeyPackage.Validate(time.Now()); err != nil {
		t.Fatalf("a fresh key package does not validate: %v", err)
	}

	for _, tc := range []struct {
		name string
		mung func(p *KeyPackage)
		want error
	}{
		{"expired", func(p *KeyPackage) {
			p.LeafNode.Lifetime.NotAfter = uint64(time.Now().Add(-time.Hour).Unix())
		}, ErrExpired},
		{"wrong source", func(p *KeyPackage) {
			p.LeafNode.Source = LeafNodeSourceUpdate
		}, ErrBadLeafNodeSource},
		{"init key reused", func(p *KeyPackage) {
			p.InitKey = p.LeafNode.EncryptionKey
		}, ErrDuplicateLeafKey},
		{"bad signature", func(p *KeyPackage) {
			p.Signature[0] ^= 1
		}, ErrBadSignature},
		{"extension not in capabilities", func(p *KeyPackage) {
			p.LeafNode.Extensions = Extensions{{Type: 0xff00, Data: []byte("x")}}
		}, ErrUnsupportedCapability},
		{"default extension not listed", func(p *KeyPackage) {
			// RFC 9420, Section 7.2: the default extension
			// types must not be listed, and are supported.
			p.LeafNode.Extensions = Extensions{{Type: ExtensionTypeApplicationID, Data: []byte("x")}}
		}, nil},
		{"credential not in capabilities", func(p *KeyPackage) {
			p.LeafNode.Capabilities.Credentials = nil
		}, ErrUnsupportedCapability},
	} {
		kp := *c.KeyPackage
		kp.LeafNode = c.KeyPackage.LeafNode
		kp.Signature = append([]byte(nil), c.KeyPackage.Signature...)
		tc.mung(&kp)
		// The leaf is signed as it was; changing it invalidates
		// the signature too, so re-sign where the test is not
		// about the signature.
		if tc.want != ErrBadSignature && tc.want != ErrBadLeafNodeSource {
			if err := kp.LeafNode.Sign(cs, c.SignaturePriv, nil, 0); err != nil {
				t.Fatal(err)
			}
			if err := kp.Sign(c.SignaturePriv); err != nil {
				t.Fatal(err)
			}
		}
		if err := kp.Validate(time.Now()); !errors.Is(err, tc.want) {
			t.Errorf("%s: Validate = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestCommitRejectsBadLeaf(t *testing.T) {
	cs := testSuite()
	alice := newTestClient(t, cs, "alice")
	bob := newTestClient(t, cs, "bob")
	g, err := alice.NewGroup([]byte("group"), nil)
	if err != nil {
		t.Fatal(err)
	}

	// A key package whose leaf reuses the committer's encryption
	// key cannot join: RFC 9420, Section 7.3 requires signature
	// and encryption keys to be unique among the members.
	kp := *bob.KeyPackage
	kp.LeafNode.EncryptionKey = alice.KeyPackage.LeafNode.EncryptionKey
	if err := kp.LeafNode.Sign(cs, bob.SignaturePriv, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := kp.Sign(bob.SignaturePriv); err != nil {
		t.Fatal(err)
	}
	add := &Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: kp}}
	if _, _, _, err := g.Commit([]*Proposal{add}); !errors.Is(err, ErrDuplicateLeafKey) {
		t.Errorf("Commit = %v, want %v", err, ErrDuplicateLeafKey)
	}

	// An expired key package cannot be sent, even though one may
	// be received.
	kp = *bob.KeyPackage
	kp.LeafNode.Lifetime.NotAfter = uint64(time.Now().Add(-time.Hour).Unix())
	if err := kp.LeafNode.Sign(cs, bob.SignaturePriv, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := kp.Sign(bob.SignaturePriv); err != nil {
		t.Fatal(err)
	}
	add = &Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: kp}}
	if _, _, _, err := g.Commit([]*Proposal{add}); !errors.Is(err, ErrExpired) {
		t.Errorf("Commit with an expired key package = %v, want %v", err, ErrExpired)
	}
}

// A client adding a member checks that the member's capabilities list
// every extension in the group context, the default types aside. See
// RFC 9420, Section 13.4.
func TestAddSupportsGroupContextExtensions(t *testing.T) {
	cs := testSuite()
	const custom ExtensionType = 0xff00
	listing := func(name string) *Client {
		c := newTestClient(t, cs, name)
		c.KeyPackage.LeafNode.Capabilities.Extensions = []ExtensionType{custom}
		if err := c.KeyPackage.LeafNode.Sign(cs, c.SignaturePriv, nil, 0); err != nil {
			t.Fatal(err)
		}
		if err := c.KeyPackage.Sign(c.SignaturePriv); err != nil {
			t.Fatal(err)
		}
		return c
	}
	alice, bob, carol := listing("alice"), newTestClient(t, cs, "bob"), listing("carol")
	// external_senders is a default type, which no client lists.
	exts := Extensions{{Type: custom, Data: []byte("on")}}
	if err := exts.Set(ExtensionTypeExternalSenders, &ExternalSenders{}); err != nil {
		t.Fatal(err)
	}
	g, err := alice.NewGroup([]byte("group"), exts)
	if err != nil {
		t.Fatal(err)
	}
	add := func(c *Client) *Proposal {
		return &Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *c.KeyPackage}}
	}
	if _, _, _, err := g.Commit([]*Proposal{add(bob)}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Errorf("Commit adding a member lacking the group's extension = %v, want %v", err, ErrUnsupportedCapability)
	}
	if _, _, _, err := g.Commit([]*Proposal{add(carol)}); err != nil {
		t.Errorf("Commit adding a member listing the group's extension: %v", err)
	}
}
