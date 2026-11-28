package mls_test

import (
	"fmt"
	"time"

	"github.com/tmc/mls"
)

func ExampleGroup_MarshalState() {
	client, e := mls.NewClient(mls.P256AES128GCMSHA256P256, mls.Credential{Type: mls.CredentialTypeBasic, Identity: []byte("alice")}, time.Hour)
	if e != nil {
		fmt.Println(e)
		return
	}
	group, e := client.NewGroup([]byte("state-example"), nil)
	if e != nil {
		fmt.Println(e)
		return
	}
	// These bytes contain private keys. An application must encrypt them, keep
	// exclusive ownership, and never restore an older authentic copy.
	state, e := group.MarshalState()
	if e != nil {
		fmt.Println(e)
		return
	}
	restored, e := mls.UnmarshalGroupState(state, mls.StateHooks{})
	if e != nil {
		fmt.Println(e)
		return
	}
	fmt.Println(string(restored.Context.GroupID), restored.Epoch())
	// Output: state-example 0
}
func ExampleUnmarshalGroupState() {
	ExampleGroup_MarshalState()
	// Output: state-example 0
}
