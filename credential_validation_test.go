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
