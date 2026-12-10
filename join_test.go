package mls

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// A joinCase is a welcome for dave, who joins a group of alice, bob
// and carol by alice's commit, together with what dave needs to
// forge a variant of it as alice.
type joinCase struct {
	cs      CipherSuite
	dave    *Client
	welcome *Welcome
	tree    RatchetTree // the tree dave should end up with
	signer  []byte      // alice's signature key, to sign a forged group info
}

func newJoinCase(t *testing.T) *joinCase {
	t.Helper()
	a, _, _ := threeMember(t)
	cs := a.CipherSuite
	dave := newTestClient(t, cs, "dave")
	a2, _, w, err := a.Commit([]*Proposal{{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *dave.KeyPackage}}})
	if err != nil {
		t.Fatal(err)
	}
	return &joinCase{cs: cs, dave: dave, welcome: send(t, w).Welcome, tree: a2.Tree, signer: a.client.SignaturePriv}
}

func (jc *joinCase) joiner() *Client {
	dave := *jc.dave
	dave.InitPriv = bytes.Clone(jc.dave.InitPriv)
	return &dave
}

// forge returns the welcome a committer lying to dave could send in
// place of the real one: the real one decrypted as dave, with edit
// applied to its group info and to dave's group secrets, then signed
// and sealed again with alice's keys, so that only the edit is wrong.
func (jc *joinCase) forge(t *testing.T, edit func(*GroupInfo, *GroupSecrets)) *Welcome {
	t.Helper()
	ref, err := jc.dave.KeyPackage.Ref()
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := jc.welcome.GroupSecrets(ref, jc.dave.InitPriv)
	if err != nil {
		t.Fatal(err)
	}
	welcomeSecret, err := jc.cs.WelcomeSecret(secrets.JoinerSecret, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := jc.welcome.GroupInfo(welcomeSecret)
	if err != nil {
		t.Fatal(err)
	}
	edit(info, secrets)
	if info.GroupContext.CipherSuite == jc.cs {
		if err := info.Sign(jc.signer); err != nil {
			t.Fatal(err)
		}
	}
	w := &Welcome{CipherSuite: jc.cs}
	if err := w.SetGroupInfo(welcomeSecret, info); err != nil {
		t.Fatal(err)
	}
	if err := w.AddMember(ref, jc.dave.KeyPackage.InitKey, secrets); err != nil {
		t.Fatal(err)
	}
	return send(t, &Message{Version: Version10, WireFormat: WireFormatWelcome, Welcome: w}).Welcome
}

// editTree applies edit to the ratchet tree a group info carries. If
// rehash is set, the group context is given the edited tree's hash,
// so that the edit gets past the tree hash check to the ones after it.
func editTree(t *testing.T, cs CipherSuite, info *GroupInfo, rehash bool, edit func(RatchetTree)) {
	t.Helper()
	var tree RatchetTree
	if ok, err := info.Extensions.Decode(ExtensionTypeRatchetTree, &tree); err != nil || !ok {
		t.Fatalf("group info has no ratchet tree: %v", err)
	}
	edit(tree)
	if err := info.Extensions.Set(ExtensionTypeRatchetTree, &tree); err != nil {
		t.Fatal(err)
	}
	if rehash {
		h, err := tree.RootHash(cs)
		if err != nil {
			t.Fatal(err)
		}
		info.GroupContext.TreeHash = h
	}
}

func withoutTree(info *GroupInfo) {
	info.Extensions = slices.DeleteFunc(info.Extensions, func(e Extension) bool {
		return e.Type == ExtensionTypeRatchetTree
	})
}

// Join must refuse a welcome whose group info or group secrets do not
// describe the group the other members are in, even one signed and
// sealed by the committer, who holds every key needed to forge it.
// Each case changes one thing and names the check that must catch it.
func TestJoinForged(t *testing.T) {
	flip := func(b []byte) { b[len(b)-1] ^= 1 }
	tests := []struct {
		name string
		edit func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets)
		want error
	}{
		{"psk nonce", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			s.PSKs = []PreSharedKeyID{{Type: PSKTypeExternal, PSKID: []byte("k"), PSKNonce: []byte{0}}}
		}, ErrBadPSKNonce},
		{"cipher suite", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			info.GroupContext.CipherSuite++
		}, ErrUnsupportedCipherSuite},
		{"version", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			info.GroupContext.Version++
		}, ErrUnsupportedVersion},
		{"no tree", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			withoutTree(info)
		}, ErrNoRatchetTree},
		{"tree shape", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			editTree(t, cs, info, false, func(tree RatchetTree) {
				tree[len(tree)-1] = &Node{Type: NodeTypeParent, Parent: &ParentNode{}}
			})
		}, ErrMalformedTree},
		{"tree hash", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			flip(info.GroupContext.TreeHash)
		}, ErrBadTreeHash},
		{"tree without its hash", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			// Leave carol out of the tree dave sees.
			editTree(t, cs, info, false, func(tree RatchetTree) { tree[4] = nil })
		}, ErrBadTreeHash},
		{"parent key", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			// Replace the root's key with one alice alone holds.
			_, pub, err := cs.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			editTree(t, cs, info, true, func(tree RatchetTree) {
				root := *tree[3].Parent
				root.EncryptionKey = pub
				tree[3] = &Node{Type: NodeTypeParent, Parent: &root}
			})
		}, ErrBadParentHash},
		{"signer range", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			info.Signer = 99
		}, ErrLeafRange},
		{"signer", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			info.Signer = 1 // bob, whose key did not sign it
		}, ErrBadSignature},
		{"confirmation tag", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			flip(info.ConfirmationTag)
		}, ErrBadConfirmationTag},
		{"epoch", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			info.GroupContext.Epoch++
		}, ErrBadConfirmationTag},
		{"transcript", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			flip(info.GroupContext.ConfirmedTranscriptHash)
		}, ErrBadConfirmationTag},
		{"path secret", func(t *testing.T, cs CipherSuite, info *GroupInfo, s *GroupSecrets) {
			if s.PathSecret == nil {
				t.Fatal("dave was sent no path secret")
			}
			flip(s.PathSecret)
		}, ErrBadTreeKEM},
	}
	jc := newJoinCase(t)
	t.Run("unchanged", func(t *testing.T) {
		w := jc.forge(t, func(*GroupInfo, *GroupSecrets) {})
		if _, err := jc.joiner().Join(w, nil); err != nil {
			t.Fatalf("Join of the welcome signed again: %v", err)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := jc.forge(t, func(info *GroupInfo, s *GroupSecrets) { tt.edit(t, jc.cs, info, s) })
			if _, err := jc.joiner().Join(w, nil); !errors.Is(err, tt.want) {
				t.Errorf("Join = %v, want %v", err, tt.want)
			}
		})
	}
}

// A welcome that does not carry the ratchet tree leaves the joiner to
// get it some other way, typically from the delivery service, which is
// not trusted with it. Join must accept the tree the group has and
// refuse any other.
func TestJoinTreeOutOfBand(t *testing.T) {
	jc := newJoinCase(t)
	w := jc.forge(t, func(info *GroupInfo, _ *GroupSecrets) { withoutTree(info) })

	stale := jc.tree.Clone()
	stale.Remove(3) // dave's leaf, as before the commit
	blanked := jc.tree.Clone()
	blanked.Remove(2)
	tests := []struct {
		name string
		tree RatchetTree
		want error
	}{
		{"none", nil, ErrNoRatchetTree},
		{"before the commit", stale, ErrBadTreeHash},
		{"member removed", blanked, ErrBadTreeHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := jc.joiner().Join(w, tt.tree); !errors.Is(err, tt.want) {
				t.Errorf("Join = %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("the group's tree", func(t *testing.T) {
		g, err := jc.joiner().Join(w, jc.tree)
		if err != nil {
			t.Fatalf("Join: %v", err)
		}
		if g.Index != 3 {
			t.Errorf("dave joined at leaf %d, want 3", g.Index)
		}
	})
}

// A client joins only a group whose context carries no extension it
// does not support, the default types aside. See RFC 9420, Section
// 13.4. The welcome is forged as alice, who holds the joiner secret
// and so can confirm any group context she likes; an honest adder
// would not have added dave.
func TestJoinUnsupportedGroupContextExtension(t *testing.T) {
	jc := newJoinCase(t)
	withExtension := func(t *testing.T, e Extension) *Welcome {
		return jc.forge(t, func(info *GroupInfo, s *GroupSecrets) {
			info.GroupContext.Extensions = append(info.GroupContext.Extensions, e)
			sched, err := newKeySchedule(jc.cs, s.JoinerSecret, nil, &info.GroupContext)
			if err != nil {
				t.Fatal(err)
			}
			if info.ConfirmationTag, err = jc.cs.ConfirmationTag(sched.ConfirmationKey, info.GroupContext.ConfirmedTranscriptHash); err != nil {
				t.Fatal(err)
			}
		})
	}
	w := withExtension(t, Extension{Type: 0xff00, Data: []byte("on")})
	if _, err := jc.joiner().Join(w, nil); !errors.Is(err, ErrUnsupportedCapability) {
		t.Errorf("Join of a group with an unsupported extension = %v, want %v", err, ErrUnsupportedCapability)
	}
	var senders Extensions
	if err := senders.Set(ExtensionTypeExternalSenders, &ExternalSenders{}); err != nil {
		t.Fatal(err)
	}
	w = withExtension(t, senders[0])
	if _, err := jc.joiner().Join(w, nil); err != nil {
		t.Errorf("Join of a group with a default extension: %v", err)
	}
}
