package mls

import "testing"

func fuzzSeedStates(f *testing.F) [][]byte {
	f.Helper()
	cs := X25519AES128GCMSHA256Ed25519
	var seeds [][]byte

	// 1. Initial single-member group (epoch 0, no joiner/welcome secret).
	alice := newTestClient(f, cs, "alice")
	g0, err := alice.NewGroup([]byte("fuzz-group"), nil)
	if err != nil {
		f.Fatal(err)
	}
	b, err := g0.MarshalState()
	if err != nil {
		f.Fatal(err)
	}
	seeds = append(seeds, b)

	// 2. Three-member group with skipped keys and consumed InitPriv.
	bob := newTestClient(f, cs, "bob")
	carol := newTestClient(f, cs, "carol")
	g1, _, w, err := g0.Commit([]*Proposal{
		{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *bob.KeyPackage}},
		{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *carol.KeyPackage}},
	})
	if err != nil {
		f.Fatal(err)
	}
	gb, err := bob.Join(w.Welcome, g1.Tree)
	if err != nil {
		f.Fatal(err)
	}
	gb.client.InitPriv = nil
	var msgs []*Message
	for _, text := range []string{"m0", "m1", "m2"} {
		m, err := g1.Protect(nil, []byte(text))
		if err != nil {
			f.Fatal(err)
		}
		msgs = append(msgs, send(f, m))
	}
	// Decrypt out of order so gb retains skipped keys.
	if _, err := gb.Unprotect(msgs[2]); err != nil {
		f.Fatal(err)
	}
	b, err = gb.MarshalState()
	if err != nil {
		f.Fatal(err)
	}
	seeds = append(seeds, b)

	// 3. Group with staged proposals and staged update keys.
	dave := newTestClient(f, cs, "dave")
	if _, err := g1.Propose(&Proposal{Type: ProposalTypeAdd, Add: &Add{KeyPackage: *dave.KeyPackage}}); err != nil {
		f.Fatal(err)
	}
	encPriv, encPub, err := cs.GenerateKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	sigPriv, sigPub, err := cs.GenerateSignatureKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	leaf := *g1.Tree.Leaf(g1.Index)
	leaf.EncryptionKey = encPub
	leaf.SignatureKey = sigPub
	leaf.Source = LeafNodeSourceUpdate
	leaf.Lifetime = Lifetime{}
	if err := leaf.Sign(cs, sigPriv, g1.Context.GroupID, g1.Index); err != nil {
		f.Fatal(err)
	}
	if _, err := g1.ProposeUpdateKeys(&leaf, encPriv, sigPriv); err != nil {
		f.Fatal(err)
	}
	b, err = g1.MarshalState()
	if err != nil {
		f.Fatal(err)
	}
	seeds = append(seeds, b)

	return seeds
}

func FuzzUnmarshalGroupState(f *testing.F) {
	for _, s := range fuzzSeedStates(f) {
		f.Add(s)
	}
	// Malformed JSON and boundary inputs.
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte("[]"))
	f.Add([]byte(`{"Format":1}`))
	f.Add([]byte(`{"Format":2}`))
	f.Add([]byte(`{"Format":1,"Unknown":true}`))
	f.Add([]byte(`{not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		g, err := UnmarshalGroupState(data, StateHooks{})
		if err != nil {
			return
		}
		if _, err := g.MarshalState(); err != nil {
			t.Fatalf("UnmarshalGroupState succeeded but MarshalState failed: %v", err)
		}
	})
}
