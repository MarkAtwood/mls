package mls

import (
	"bytes"
	"errors"
	"testing"
)

func TestCredentialValidation(t *testing.T) {
	cs := testSuite()
	alice, bob := newTestClient(t, cs, "alice"), newTestClient(t, cs, "bob")
	rejected := errors.New("application credential rejected")
	alice.ValidateCredential = func(*Credential, SignaturePublicKey) error { return rejected }
	if _, err := alice.NewGroup([]byte("group"), nil); !errors.Is(err, rejected) {
		t.Fatalf("NewGroup: %v", err)
	}
	alice.ValidateCredential = nil
	ga, err := alice.NewGroup([]byte("group"), nil)
	if err != nil {
		t.Fatal(err)
	}
	alice.ValidateCredential = func(c *Credential, _ SignaturePublicKey) error {
		if bytes.Equal(c.Identity, []byte("bob")) {
			return rejected
		}
		return nil
	}
	add := []*Proposal{{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *bob.KeyPackage}}}
	if _, _, _, err := ga.Commit(add); !errors.Is(err, rejected) {
		t.Fatalf("Commit: %v", err)
	}
	alice.ValidateCredential = nil
	next, _, welcome, err := ga.Commit(add)
	if err != nil {
		t.Fatal(err)
	}
	bob.ValidateCredential = func(*Credential, SignaturePublicKey) error { return rejected }
	if _, err := bob.Join(send(t, welcome).Welcome, next.Tree); !errors.Is(err, rejected) {
		t.Fatalf("Join: %v", err)
	}
	info, err := next.GroupInfo()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.JoinExternal(info.GroupInfo, next.Tree, nil); !errors.Is(err, rejected) {
		t.Fatalf("JoinExternal: %v", err)
	}
	bob.ValidateCredential = nil
	member, err := bob.Join(send(t, welcome).Welcome, next.Tree)
	if err != nil {
		t.Fatal(err)
	}
	_, commit, _, err := member.Commit(nil)
	if err != nil {
		t.Fatal(err)
	}
	alice.ValidateCredential = func(c *Credential, _ SignaturePublicKey) error {
		if bytes.Equal(c.Identity, []byte("bob")) {
			return rejected
		}
		return nil
	}
	if _, _, err := next.Handle(send(t, commit)); !errors.Is(err, rejected) {
		t.Fatalf("ApplyCommit: %v", err)
	}
}

func TestCredentialValidationProposals(t *testing.T) {
	for _, typ := range []ProposalType{ProposalTypeAdd, ProposalTypeUpdate} {
		t.Run(typ.String(), func(t *testing.T) {
			a, b, _ := threeMember(t)
			var p *Proposal
			var leaf *LeafNode
			if typ == ProposalTypeAdd {
				client := newTestClient(t, a.CipherSuite, "dave")
				leaf = &client.KeyPackage.LeafNode
				p = &Proposal{Type: typ, Add: &Add{KeyPackage: *client.KeyPackage}}
			} else {
				leaf, _, _ = rotate(t, b)
				p = &Proposal{Type: typ, Update: &Update{LeafNode: *leaf}}
			}
			msg, err := b.Propose(p)
			if err != nil {
				t.Fatal(err)
			}
			content, err := a.Unprotect(send(t, msg))
			if err != nil {
				t.Fatal(err)
			}
			identity, key := bytes.Clone(leaf.Credential.Identity), bytes.Clone(leaf.SignatureKey)
			rejected := errors.New("application credential rejected")
			accept, calls := false, 0
			a.client.ValidateCredential = func(c *Credential, pub SignaturePublicKey) error {
				calls++
				if !bytes.Equal(c.Identity, identity) || !bytes.Equal(pub, key) {
					t.Error("validator received the wrong credential or signature key")
				}
				if !accept {
					return rejected
				}
				return nil
			}
			if err := a.AddProposal(content); !errors.Is(err, rejected) {
				t.Fatalf("AddProposal: %v", err)
			}
			if len(a.proposals) != 0 || len(a.updated) != 0 {
				t.Fatal("rejected proposal changed the pending proposals")
			}
			accept = true
			if err := a.AddProposal(content); err != nil {
				t.Fatalf("AddProposal with accepting validator: %v", err)
			}
			if calls != 2 {
				t.Fatalf("validator called %d times, want 2", calls)
			}
		})
	}
}

func TestCredentialValidationUpdate(t *testing.T) {
	_, b, _ := threeMember(t)
	cs := b.CipherSuite
	priv, pub, err := cs.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	leaf := *b.Tree.Leaf(b.Index)
	leaf.EncryptionKey = pub
	leaf.Source = LeafNodeSourceUpdate
	leaf.Lifetime = Lifetime{}
	leaf.ParentHash = nil
	if err := leaf.Sign(cs, b.signaturePriv, b.Context.GroupID, b.Index); err != nil {
		t.Fatal(err)
	}
	identity, key := bytes.Clone(leaf.Credential.Identity), bytes.Clone(leaf.SignatureKey)
	rejected := errors.New("application credential rejected")
	accept := false
	b.client.ValidateCredential = func(c *Credential, pub SignaturePublicKey) error {
		if !bytes.Equal(c.Identity, identity) || !bytes.Equal(pub, key) {
			t.Error("validator received the wrong credential or signature key")
		}
		if !accept {
			return rejected
		}
		return nil
	}
	if _, err := b.ProposeUpdate(&leaf, priv); !errors.Is(err, rejected) {
		t.Fatalf("ProposeUpdate: %v", err)
	}
	if len(b.proposals) != 0 || len(b.updates) != 0 {
		t.Fatal("rejected update changed the pending proposals or keys")
	}
	accept = true
	if _, err := b.ProposeUpdate(&leaf, priv); err != nil {
		t.Fatalf("ProposeUpdate with accepting validator: %v", err)
	}
}

func TestCredentialValidationExternalSelf(t *testing.T) {
	a, _, _ := threeMember(t)
	info, err := a.GroupInfo()
	if err != nil {
		t.Fatal(err)
	}
	client := newTestClient(t, a.CipherSuite, "dave")
	rejected := errors.New("application credential rejected")
	client.ValidateCredential = func(c *Credential, _ SignaturePublicKey) error {
		if bytes.Equal(c.Identity, client.KeyPackage.LeafNode.Credential.Identity) {
			return rejected
		}
		return nil
	}
	group, commit, err := client.JoinExternal(info.GroupInfo, nil, nil)
	if !errors.Is(err, rejected) || group != nil || commit != nil {
		t.Fatalf("JoinExternal = %v, %v, %v, want no group or commit and credential rejection", group, commit, err)
	}
}
