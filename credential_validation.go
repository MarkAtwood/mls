package mls

import "fmt"

func (c *Client) validateCredentials(tree RatchetTree) error {
	if c.ValidateCredential == nil {
		return nil
	}
	for i, leaf := range tree.Members() {
		if err := c.ValidateCredential(&leaf.Credential, leaf.SignatureKey); err != nil {
			return fmt.Errorf("mls: credential at leaf %d: %w", i, err)
		}
	}
	return nil
}
