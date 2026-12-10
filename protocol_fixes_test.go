package mls

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// A private commit that arrives before a proposal it references fails
// with ErrUnknownProposal after Unprotect has already consumed the
// sender's handshake ratchet key. Handle must still return the
// authenticated content so the caller can retry ApplyCommit once the
// proposal arrives.
func TestHandleReturnsContentOnCommitBeforeProposal(t *testing.T) {
	for _, private := range []bool{false, true} {
		name := "public"
		if private {
			name = "private"
		}
		t.Run(name, func(t *testing.T) {
			cs := testSuite()
			alice, bob, carol, ga, gb, gc := setup(t, cs)
			for _, c := range []*Client{alice, bob, carol} {
				c.PublicHandshake = !private
			}
			dave := newTestClient(t, cs, "dave")
			prop, err := gb.Propose(&Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *dave.KeyPackage}})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := ga.Handle(send(t, prop)); err != nil {
				t.Fatal(err)
			}
			ga2, commit, _, err := ga.Commit(nil)
			if err != nil {
				t.Fatal(err)
			}

			// Carol receives the commit before Bob's proposal.
			next, c, err := gc.Handle(send(t, commit))
			if next != nil {
				t.Fatalf("Handle returned non-nil group on error")
			}
			if !errors.Is(err, ErrUnknownProposal) {
				t.Fatalf("Handle = %v, want ErrUnknownProposal", err)
			}
			if c == nil {
				t.Fatalf("Handle returned nil content after Unprotect succeeded")
			}

			// Once Bob's proposal arrives, Carol retries ApplyCommit(c).
			if _, _, err := gc.Handle(send(t, prop)); err != nil {
				t.Fatal(err)
			}
			gc2, err := gc.ApplyCommit(c)
			if err != nil {
				t.Fatalf("ApplyCommit retry failed: %v", err)
			}
			if !bytes.Equal(gc2.EpochAuthenticator(), ga2.EpochAuthenticator()) {
				t.Error("carol did not reach alice's epoch after ApplyCommit retry")
			}
		})
	}
}

// Handle must also return the authenticated content when AddProposal
// rejects a proposal after Unprotect succeeded.
func TestHandleReturnsContentOnProposalError(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, _, _ := setup(t, cs)
	dave := newTestClient(t, cs, "dave")
	ask, err := dave.ProposeAdd(ga.Context.GroupID, ga.Epoch())
	if err != nil {
		t.Fatal(err)
	}
	next, c, err := ga.Handle(send(t, ask))
	if next != nil {
		t.Fatal("Handle returned non-nil group on error")
	}
	if !errors.Is(err, ErrExternalProposal) {
		t.Fatalf("Handle = %v, want ErrExternalProposal", err)
	}
	if c == nil {
		t.Fatal("Handle returned nil content after Unprotect succeeded")
	}
}

// After a commit covering a Reinit, GroupInfo must refuse to publish
// an external-join descriptor for the retired group.
func TestGroupInfoAfterReinit(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, gb, gc := setup(t, cs)
	ri := &Reinit{GroupID: []byte("successor"), Version: Version10, CipherSuite: cs}
	msg, err := gb.Propose(&Proposal{Type: ProposalTypeReinit, Reinit: ri})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ga.Handle(send(t, msg)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gc.Handle(send(t, msg)); err != nil {
		t.Fatal(err)
	}
	ga2, commit, _, err := ga.Commit(nil)
	if err != nil {
		t.Fatal(err)
	}
	gb2, _, err := gb.Handle(send(t, commit))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ga2.GroupInfo(); !errors.Is(err, ErrReinitialized) {
		t.Errorf("ga2.GroupInfo() = %v, want ErrReinitialized", err)
	}
	if _, err := gb2.GroupInfo(); !errors.Is(err, ErrReinitialized) {
		t.Errorf("gb2.GroupInfo() = %v, want ErrReinitialized", err)
	}
}

// After a commit covering a Reinit, Protect must refuse to send
// application data in the retired group. See RFC 9420, Section 12.4.2.
func TestProtectAfterReinit(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, gb, _ := setup(t, cs)
	ri := &Reinit{GroupID: []byte("successor"), Version: Version10, CipherSuite: cs}
	ga2, commit, _, err := ga.Commit([]*Proposal{{Type: ProposalTypeReinit, Reinit: ri}})
	if err != nil {
		t.Fatal(err)
	}
	gb2, _, err := gb.Handle(send(t, commit))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ga2.Protect(nil, []byte("hello")); !errors.Is(err, ErrReinitialized) {
		t.Errorf("ga2.Protect() = %v, want ErrReinitialized", err)
	}
	if _, err := gb2.Protect(nil, []byte("hello")); !errors.Is(err, ErrReinitialized) {
		t.Errorf("gb2.Protect() = %v, want ErrReinitialized", err)
	}
}

// When an external resync removes a member's leaf and immediately
// occupies that same leaf index, the removed member must get
// ErrRemoved rather than ErrBadTreeKEM.
func TestResyncRemovingSelfReturnsErrRemoved(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, gb, gc := setup(t, cs) // alice=0, bob=1, carol=2

	// A second "bob" device: same basic credential, new keys.
	bobPhone, err := NewClient(cs, Credential{Type: CredentialTypeBasic, Identity: []byte("bob")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	infoMsg, err := ga.GroupInfo()
	if err != nil {
		t.Fatal(err)
	}
	info := send(t, infoMsg).GroupInfo
	var tree RatchetTree
	if _, err := info.Extensions.Decode(ExtensionTypeRatchetTree, &tree); err != nil {
		t.Fatal(err)
	}
	var pub ExternalPub
	if _, err := info.Extensions.Decode(ExtensionTypeExternalPub, &pub); err != nil {
		t.Fatal(err)
	}
	kemOutput, initSecret, err := cs.ExternalInit(pub.ExternalPub)
	if err != nil {
		t.Fatal(err)
	}
	interim, err := cs.InterimTranscriptHash(info.GroupContext.ConfirmedTranscriptHash, info.ConfirmationTag)
	if err != nil {
		t.Fatal(err)
	}
	g := &Group{
		CipherSuite:   cs,
		Context:       info.GroupContext,
		Tree:          tree.Clone(),
		schedule:      &keySchedule{CipherSuite: cs, InitSecret: initSecret},
		client:        bobPhone,
		signaturePriv: bytes.Clone(bobPhone.SignaturePriv),
		interim:       interim,
		proposals:     make(map[string]*AuthenticatedContent),
		updated:       make(map[LeafIndex]string),
		updates:       make(map[updateKey]updateKeys),
		resumption:    make(map[uint64][]byte),
	}
	props := []*Proposal{
		{Type: ProposalTypeExternalInit, ExternalInit: &ExternalInit{KEMOutput: kemOutput}},
		{Type: ProposalTypeRemove, Remove: &Remove{Removed: 1}}, // bob's old leaf
	}
	_, ext, _, err := g.commit(props, SenderTypeNewMemberCommit)
	if err != nil {
		t.Fatalf("building resync commit: %v", err)
	}
	ga2, _, err := ga.Handle(send(t, ext))
	if err != nil {
		t.Fatalf("alice Handle: %v", err)
	}
	if _, _, err := gc.Handle(send(t, ext)); err != nil {
		t.Fatalf("carol Handle: %v", err)
	}
	if !bytes.Equal(ga2.Tree.Leaf(1).SignatureKey, bobPhone.KeyPackage.LeafNode.SignatureKey) {
		t.Fatal("leaf 1 was not taken by bob's resyncing device")
	}
	if _, _, err := gb.Handle(send(t, ext)); !errors.Is(err, ErrRemoved) {
		t.Errorf("removed member Handle = %v, want ErrRemoved", err)
	}
}

// By default Join clears Client.InitPriv on success so a Welcome
// cannot be replayed (RFC 9420, Section 16.8). Failed joins leave
// InitPriv intact, and ReuseKeyPackage opts into last-resort reuse.
func TestJoinConsumesKeyPackage(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, _, _ := setup(t, cs)
	dave := newTestClient(t, cs, "dave")
	ga2, _, w, err := ga.Commit([]*Proposal{{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *dave.KeyPackage}}})
	if err != nil {
		t.Fatal(err)
	}

	// A failed Join must not consume InitPriv.
	bad := send(t, w).Welcome
	bad.CipherSuite = cs + 1
	if _, err := dave.Join(bad, nil); !errors.Is(err, ErrUnsupportedCipherSuite) {
		t.Fatalf("bad Join = %v, want ErrUnsupportedCipherSuite", err)
	}
	if len(dave.InitPriv) == 0 {
		t.Fatal("failed Join cleared InitPriv")
	}

	// First valid Join succeeds and consumes InitPriv.
	gd, err := dave.Join(send(t, w).Welcome, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(dave.InitPriv) != 0 {
		t.Fatal("successful Join did not clear InitPriv")
	}

	// Remove Dave and attempt to replay the Welcome.
	_, rm, _, err := ga2.Commit([]*Proposal{{Type: ProposalTypeRemove, Remove: &Remove{Removed: uint32(gd.Index)}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := gd.Handle(send(t, rm)); !errors.Is(err, ErrRemoved) {
		t.Fatalf("Handle removal = %v, want ErrRemoved", err)
	}
	if _, err := dave.Join(send(t, w).Welcome, nil); !errors.Is(err, ErrConsumed) {
		t.Fatalf("replayed Join = %v, want ErrConsumed", err)
	}

	// With ReuseKeyPackage, InitPriv is retained and a second Join works.
	erin := newTestClient(t, cs, "erin")
	erin.ReuseKeyPackage = true
	_, _, w2, err := ga2.Commit([]*Proposal{{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *erin.KeyPackage}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := erin.Join(send(t, w2).Welcome, nil); err != nil {
		t.Fatalf("first Join with ReuseKeyPackage: %v", err)
	}
	if len(erin.InitPriv) == 0 {
		t.Fatal("ReuseKeyPackage cleared InitPriv")
	}
	if _, err := erin.Join(send(t, w2).Welcome, nil); err != nil {
		t.Fatalf("second Join with ReuseKeyPackage: %v", err)
	}
}

// Two ProposeUpdateKeys calls in the same epoch that reuse the same
// encryption key with different signature keys must not overwrite
// each other in Group.updates: whichever proposal is committed, the
// member seats the matching signature private key.
func TestProposeUpdateKeysCollision(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, gb, _ := setup(t, cs)

	encPriv, encPub, err := cs.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sigPriv1, sigPub1, err := cs.GenerateSignatureKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sigPriv2, sigPub2, err := cs.GenerateSignatureKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(sigPriv, sigPub []byte) *LeafNode {
		leaf := *gb.Tree.Leaf(gb.Index)
		leaf.EncryptionKey = encPub
		leaf.SignatureKey = sigPub
		leaf.Source = LeafNodeSourceUpdate
		leaf.Lifetime = Lifetime{}
		leaf.ParentHash = nil
		if err := leaf.Sign(cs, sigPriv, gb.Context.GroupID, gb.Index); err != nil {
			t.Fatal(err)
		}
		return &leaf
	}

	leaf1 := makeLeaf(sigPriv1, sigPub1)
	leaf2 := makeLeaf(sigPriv2, sigPub2)

	msg1, err := gb.ProposeUpdateKeys(leaf1, encPriv, sigPriv1)
	if err != nil {
		t.Fatal(err)
	}
	// Second update reuses encPub with a different signature key.
	if _, err := gb.ProposeUpdateKeys(leaf2, encPriv, sigPriv2); err != nil {
		t.Fatal(err)
	}

	// Alice receives and commits only the first update.
	if _, _, err := ga.Handle(send(t, msg1)); err != nil {
		t.Fatal(err)
	}
	ga2, commit, _, err := ga.Commit(nil)
	if err != nil {
		t.Fatal(err)
	}
	gb2, _, err := gb.Handle(send(t, commit))
	if err != nil {
		t.Fatalf("bob Handle commit of first update: %v", err)
	}

	// Verify Bob seated sigPriv1 by sending a signed message that Alice verifies.
	app, err := gb2.Protect(nil, []byte("hello with sig1"))
	if err != nil {
		t.Fatalf("bob Protect: %v", err)
	}
	_, content, err := ga2.Handle(send(t, app))
	if err != nil {
		t.Fatalf("alice Handle bob's message: %v", err)
	}
	if string(content.Content.ApplicationData) != "hello with sig1" {
		t.Errorf("plaintext = %q, want %q", content.Content.ApplicationData, "hello with sig1")
	}
}

// secretTree.secret must not delete or mutate t.secrets when
// ExpandWithLabel fails.
func TestSecretTreeAtomicityOnError(t *testing.T) {
	rootSecret := bytes.Repeat([]byte{0x42}, 32)
	st := newSecretTree(CipherSuite(0), 4, rootSecret)
	r := root(st.n)

	if _, err := st.secret(0); err == nil {
		t.Fatal("expected error for invalid cipher suite")
	}
	if got, ok := st.secrets[r]; !ok || !bytes.Equal(got, rootSecret) {
		t.Fatalf("root secret was mutated or deleted on derivation error")
	}

	// Normal derivation deletes consumed ancestors and rejects reuse.
	cs := testSuite()
	st2 := newSecretTree(cs, 4, bytes.Repeat([]byte{0x11}, cs.HashSize()))
	if _, err := st2.secret(0); err != nil {
		t.Fatalf("secret(0): %v", err)
	}
	if _, err := st2.secret(0); !errors.Is(err, ErrConsumed) {
		t.Errorf("second secret(0) = %v, want ErrConsumed", err)
	}
	if _, err := st2.secret(2); err != nil {
		t.Fatalf("secret(2): %v", err)
	}
}

// A stale consume closure from ratchet.Key must not roll r.generation
// backward or corrupt r.skipped, and ratchet.Next must evict skipped
// keys that fall more than maxGenerationJump behind.
func TestRatchetStaleConsumeAndNextEviction(t *testing.T) {
	cs := testSuite()
	r := &ratchet{
		cs:     cs,
		secret: bytes.Repeat([]byte{0x77}, cs.HashSize()),
	}

	// Obtain two consume closures from generation 0.
	_, _, consume2, err := r.Key(2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, consume5, err := r.Key(5)
	if err != nil {
		t.Fatal(err)
	}

	// Consume generation 5 first: r.generation becomes 6, skipped has 0..4.
	consume5()
	if r.generation != 6 {
		t.Fatalf("generation = %d, want 6", r.generation)
	}

	// Calling the stale consume2 (captured at startGen=0) must be a no-op.
	consume2()
	if r.generation != 6 {
		t.Fatalf("stale consume rolled generation to %d, want 6", r.generation)
	}
	if len(r.skipped) != 5 {
		t.Fatalf("len(skipped) = %d, want 5", len(r.skipped))
	}
	// Calling consume5 a second time must also be a no-op.
	consume5()
	if r.generation != 6 || len(r.skipped) != 5 {
		t.Fatalf("repeat consume5 mutated ratchet: gen=%d skipped=%d", r.generation, len(r.skipped))
	}

	// Advance via Next past maxGenerationJump so skipped keys are evicted.
	for range maxGenerationJump {
		if _, _, err := r.Next(); err != nil {
			t.Fatal(err)
		}
	}
	// r.generation is now maxGenerationJump + 6, so all of 0..4 have
	// r.generation - g > maxGenerationJump and must be evicted.
	if len(r.skipped) != 0 {
		t.Errorf("Next did not evict stale skipped keys: %d remain (gen=%d)", len(r.skipped), r.generation)
	}
}

// GroupContextExtensions with RequiredCapabilities must evaluate a
// member that is updated in the same commit against its updated leaf
// capabilities (RFC 9420, Section 12.1.7).
func TestGroupContextExtensionsWithConcurrentUpdate(t *testing.T) {
	const customExt ExtensionType = 0xff01

	makeClientWithExt := func(t *testing.T, cs CipherSuite, name string, withExt bool) *Client {
		t.Helper()
		c := newTestClient(t, cs, name)
		if !withExt {
			return c
		}
		c.KeyPackage.LeafNode.Capabilities.Extensions = append(c.KeyPackage.LeafNode.Capabilities.Extensions, customExt)
		if err := c.KeyPackage.LeafNode.Sign(cs, c.SignaturePriv, nil, 0); err != nil {
			t.Fatal(err)
		}
		if err := c.KeyPackage.Sign(c.SignaturePriv); err != nil {
			t.Fatal(err)
		}
		return c
	}

	makeGCE := func(t *testing.T) *Proposal {
		t.Helper()
		var exts Extensions
		if err := exts.Set(ExtensionTypeRequiredCapabilities, &RequiredCapabilities{
			ExtensionTypes: []ExtensionType{customExt},
		}); err != nil {
			t.Fatal(err)
		}
		return &Proposal{
			Type:                   ProposalTypeGroupContextExtensions,
			GroupContextExtensions: &GroupContextExtensions{Extensions: exts},
		}
	}

	for _, stagedGCE := range []bool{false, true} {
		name := "extra-gce"
		if stagedGCE {
			name = "staged-gce"
		}
		t.Run(name, func(t *testing.T) {
			cs := testSuite()
			alice := makeClientWithExt(t, cs, "alice", true)
			bob := makeClientWithExt(t, cs, "bob", false)
			carol := makeClientWithExt(t, cs, "carol", true)

			ga, err := alice.NewGroup([]byte("gce-update"), nil)
			if err != nil {
				t.Fatal(err)
			}
			ga, _, w, err := ga.Commit([]*Proposal{
				{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *bob.KeyPackage}},
				{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *carol.KeyPackage}},
			})
			if err != nil {
				t.Fatal(err)
			}
			gb, err := bob.Join(send(t, w).Welcome, nil)
			if err != nil {
				t.Fatal(err)
			}
			gc, err := carol.Join(send(t, w).Welcome, nil)
			if err != nil {
				t.Fatal(err)
			}

			gce := makeGCE(t)

			// Without Bob's update, committing GCE must fail.
			if _, _, _, err := ga.Commit([]*Proposal{gce}); !errors.Is(err, ErrProposalList) {
				t.Fatalf("Commit GCE without Bob update = %v, want ErrProposalList", err)
			}

			// Bob proposes an Update adding customExt to his capabilities.
			encPriv, encPub, err := cs.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			leaf := *gb.Tree.Leaf(gb.Index)
			leaf.EncryptionKey = encPub
			leaf.Capabilities.Extensions = append([]ExtensionType(nil), leaf.Capabilities.Extensions...)
			leaf.Capabilities.Extensions = append(leaf.Capabilities.Extensions, customExt)
			leaf.Source = LeafNodeSourceUpdate
			leaf.Lifetime = Lifetime{}
			leaf.ParentHash = nil
			if err := leaf.Sign(cs, gb.signaturePriv, gb.Context.GroupID, gb.Index); err != nil {
				t.Fatal(err)
			}
			updMsg, err := gb.ProposeUpdate(&leaf, encPriv)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := ga.Handle(send(t, updMsg)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := gc.Handle(send(t, updMsg)); err != nil {
				t.Fatal(err)
			}

			var extra []*Proposal
			if stagedGCE {
				gceMsg, err := gc.Propose(gce)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := ga.Handle(send(t, gceMsg)); err != nil {
					t.Fatal(err)
				}
				if _, _, err := gb.Handle(send(t, gceMsg)); err != nil {
					t.Fatal(err)
				}
			} else {
				extra = []*Proposal{gce}
			}

			ga2, commit, _, err := ga.Commit(extra)
			if err != nil {
				t.Fatalf("Commit GCE with Bob update: %v", err)
			}
			gb2, _, err := gb.Handle(send(t, commit))
			if err != nil {
				t.Fatalf("bob Handle: %v", err)
			}
			gc2, _, err := gc.Handle(send(t, commit))
			if err != nil {
				t.Fatalf("carol Handle: %v", err)
			}
			var req RequiredCapabilities
			ok, err := ga2.Context.Extensions.Decode(ExtensionTypeRequiredCapabilities, &req)
			if err != nil || !ok || len(req.ExtensionTypes) != 1 || req.ExtensionTypes[0] != customExt {
				t.Fatalf("RequiredCapabilities not applied: ok=%v err=%v req=%+v", ok, err, req)
			}
			if !bytes.Equal(ga2.EpochAuthenticator(), gb2.EpochAuthenticator()) ||
				!bytes.Equal(ga2.EpochAuthenticator(), gc2.EpochAuthenticator()) {
				t.Error("epoch authenticators diverged")
			}
		})
	}
}

// validateProposals must track encryption keys and signature keys
// independently (RFC 9420, Section 12.2): an encryption key matching
// another proposal's signature key is not a collision, whereas two
// proposals sharing an encryption key or sharing a signature key are.
func TestValidateProposalsSeparateEncSigKeys(t *testing.T) {
	cs := testSuite()
	_, _, _, ga, _, _ := setup(t, cs)

	sharedBytes := bytes.Repeat([]byte{0xab}, 32)
	otherEnc := bytes.Repeat([]byte{0xcd}, 32)
	otherSig := bytes.Repeat([]byte{0xef}, 32)

	add1 := proposal{
		Proposal: &Proposal{
			Type: ProposalTypeAdd,
			Add: &Add{KeyPackage: KeyPackage{LeafNode: LeafNode{
				EncryptionKey: sharedBytes,
				SignatureKey:  otherSig,
			}}},
		},
		from: Sender{Type: SenderTypeMember, LeafIndex: 0},
	}
	add2 := proposal{
		Proposal: &Proposal{
			Type: ProposalTypeAdd,
			Add: &Add{KeyPackage: KeyPackage{LeafNode: LeafNode{
				EncryptionKey: otherEnc,
				SignatureKey:  sharedBytes,
			}}},
		},
		from: Sender{Type: SenderTypeMember, LeafIndex: 0},
	}
	if err := ga.Tree.validateProposals([]proposal{add1, add2}, 0, &ga.Context); err != nil {
		t.Errorf("distinct enc/sig key sets rejected: %v", err)
	}

	dupEnc := proposal{
		Proposal: &Proposal{
			Type: ProposalTypeAdd,
			Add: &Add{KeyPackage: KeyPackage{LeafNode: LeafNode{
				EncryptionKey: sharedBytes,
				SignatureKey:  bytes.Repeat([]byte{0x01}, 32),
			}}},
		},
		from: Sender{Type: SenderTypeMember, LeafIndex: 0},
	}
	if err := ga.Tree.validateProposals([]proposal{add1, dupEnc}, 0, &ga.Context); !errors.Is(err, ErrProposalList) {
		t.Errorf("duplicate encryption key = %v, want ErrProposalList", err)
	}

	dupSig := proposal{
		Proposal: &Proposal{
			Type: ProposalTypeAdd,
			Add: &Add{KeyPackage: KeyPackage{LeafNode: LeafNode{
				EncryptionKey: bytes.Repeat([]byte{0x02}, 32),
				SignatureKey:  otherSig,
			}}},
		},
		from: Sender{Type: SenderTypeMember, LeafIndex: 0},
	}
	if err := ga.Tree.validateProposals([]proposal{add1, dupSig}, 0, &ga.Context); !errors.Is(err, ErrProposalList) {
		t.Errorf("duplicate signature key = %v, want ErrProposalList", err)
	}
}
