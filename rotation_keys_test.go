package mls

import (
	"bytes"
	"testing"
)

func TestProposeUpdateKeysRetainsKeys(t *testing.T) {
	cs := testSuite()
	client := newTestClient(t, cs, "alice")
	g, err := client.NewGroup([]byte("group"), nil)
	if err != nil {
		t.Fatal(err)
	}
	encPriv, encPub, err := cs.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var leaves []*LeafNode
	for range 2 {
		sigPriv, sigPub, err := cs.GenerateSignatureKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		leaf := *g.Tree.Leaf(g.Index)
		leaf.EncryptionKey, leaf.SignatureKey = encPub, sigPub
		leaf.Source = LeafNodeSourceUpdate
		leaf.Lifetime = Lifetime{}
		leaf.ParentHash = nil
		if err := leaf.Sign(cs, sigPriv, g.Context.GroupID, g.Index); err != nil {
			t.Fatal(err)
		}
		if _, err := g.ProposeUpdateKeys(&leaf, encPriv, sigPriv); err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, &leaf)
		clear(sigPriv)
	}
	clear(encPriv)

	// Each pending leaf must retain a matching pair, independent of the
	// other updates and of the caller's private-key buffers.
	for i, leaf := range leaves {
		found := false
		for _, priv := range g.updates {
			pub, err := cs.PublicKey(priv.encryption)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := cs.SignWithLabel(priv.signature, "UpdateKey", nil)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(pub, leaf.EncryptionKey) && cs.VerifyWithLabel(leaf.SignatureKey, "UpdateKey", nil, sig) == nil {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pending update %d lost its matching private keys", i)
		}
	}
	if !bytes.Equal(g.signaturePriv, client.SignaturePriv) {
		t.Error("staging an update changed the current epoch's signing key")
	}
}
