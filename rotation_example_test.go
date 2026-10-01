package mls_test

import (
	"fmt"
	"github.com/tmc/mls"
	"log"
	"time"
)

func ExampleGroup_ProposeUpdateKeys() {
	cs := mls.X25519AES128GCMSHA256Ed25519
	client, err := mls.NewClient(cs, mls.Credential{Type: mls.CredentialTypeBasic, Identity: []byte("member")}, time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	group, err := client.NewGroup([]byte("group"), nil)
	if err != nil {
		log.Fatal(err)
	}
	encryption, pub, err := cs.GenerateKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	signature, sigPub, err := cs.GenerateSignatureKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	leaf := *group.Tree.Leaf(group.Index)
	leaf.EncryptionKey, leaf.SignatureKey = pub, sigPub
	leaf.Source = mls.LeafNodeSourceUpdate
	leaf.Lifetime = mls.Lifetime{}
	leaf.ParentHash = nil
	if err := leaf.Sign(cs, signature, group.Context.GroupID, group.Index); err != nil {
		log.Fatal(err)
	}
	_, err = group.ProposeUpdateKeys(&leaf, encryption, signature)
	if err != nil {
		log.Fatal(err)
	}
	// Send the proposal to another member to commit. The old epoch still signs
	// with the old key; only the accepted successor uses signature.
	fmt.Println("rotation staged at epoch", group.Epoch())
	// Output: rotation staged at epoch 0
}
