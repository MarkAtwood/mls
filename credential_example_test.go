package mls_test

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/tmc/mls"
)

func ExampleClient() {
	client, err := mls.NewClient(mls.P256AES128GCMSHA256P256,
		mls.Credential{Type: mls.CredentialTypeBasic, Identity: []byte("alice")}, time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	// The application trusts this identity and signature key together.
	trustedKey := bytes.Clone(client.KeyPackage.LeafNode.SignatureKey)
	client.ValidateCredential = func(c *mls.Credential, key mls.SignaturePublicKey) error {
		if c.Type != mls.CredentialTypeBasic || !bytes.Equal(c.Identity, []byte("alice")) || !bytes.Equal(key, trustedKey) {
			return errors.New("untrusted credential")
		}
		return nil
	}
	group, err := client.NewGroup([]byte("group"), nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("credential accepted at epoch", group.Epoch())
	// Output: credential accepted at epoch 0
}
