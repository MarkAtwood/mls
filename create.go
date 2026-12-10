package mls

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"fmt"
	"maps"
	"slices"
	"time"
)

// NewClient generates the key material of one member: a signature key
// pair that outlives the group, and an init and encryption key pair
// for a single key package, which offers the client for addition to a
// group and is meant to be used once. The key package is valid from
// now until now plus lifetime.
func NewClient(cs CipherSuite, cred Credential, lifetime time.Duration) (*Client, error) {
	sigPriv, sigPub, err := cs.GenerateSignatureKeyPair()
	if err != nil {
		return nil, err
	}
	initPriv, initPub, err := cs.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	encPriv, encPub, err := cs.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	kp := &KeyPackage{
		Version:     Version10,
		CipherSuite: cs,
		InitKey:     initPub,
		LeafNode: LeafNode{
			EncryptionKey: encPub,
			SignatureKey:  sigPub,
			Credential:    cred,
			Capabilities: Capabilities{
				Versions:     []ProtocolVersion{Version10},
				CipherSuites: []CipherSuite{cs},
				Credentials:  []CredentialType{cred.Type},
			},
			Source:   LeafNodeSourceKeyPackage,
			Lifetime: Lifetime{NotBefore: uint64(now.Unix()), NotAfter: uint64(now.Add(lifetime).Unix())},
		},
	}
	// A leaf node from a key package is signed without a group, so
	// the group ID and leaf index below do not enter the signature.
	if err := kp.LeafNode.Sign(cs, sigPriv, nil, 0); err != nil {
		return nil, err
	}
	if err := kp.Sign(sigPriv); err != nil {
		return nil, err
	}
	return &Client{
		CipherSuite:    cs,
		KeyPackage:     kp,
		InitPriv:       initPriv,
		EncryptionPriv: encPriv,
		SignaturePriv:  sigPriv,
	}, nil
}

// NewGroup creates a group whose only member is c. Other members join
// by being added in a later commit. The epoch secret of the first
// epoch is random rather than derived, since there is no previous
// epoch to derive it from. See RFC 9420, Section 11.
func (c *Client) NewGroup(groupID []byte, extensions Extensions) (*Group, error) {
	cs := c.CipherSuite
	if err := c.validateCredentials(RatchetTree{{Type: NodeTypeLeaf, Leaf: &c.KeyPackage.LeafNode}}); err != nil {
		return nil, err
	}
	tree := RatchetTree{{Type: NodeTypeLeaf, Leaf: new(c.KeyPackage.LeafNode)}}
	root, err := tree.RootHash(cs)
	if err != nil {
		return nil, err
	}
	g := &Group{
		CipherSuite: cs,
		Context: GroupContext{
			Version:     Version10,
			CipherSuite: cs,
			GroupID:     groupID,
			TreeHash:    root,
			Extensions:  extensions,
		},
		Tree:          tree,
		Secrets:       NewTreeSecrets(0, c.EncryptionPriv),
		client:        c,
		signaturePriv: bytes.Clone(c.SignaturePriv),
		proposals:     make(map[string]*AuthenticatedContent),
		updates:       make(map[updateKey]updateKeys),
		resumption:    make(map[uint64][]byte),
	}
	epochSecret := make([]byte, cs.HashSize())
	if _, err := rand.Read(epochSecret); err != nil {
		return nil, err
	}
	if g.schedule, err = newEpochSchedule(cs, epochSecret); err != nil {
		return nil, err
	}
	tag, err := cs.ConfirmationTag(g.schedule.ConfirmationKey, nil)
	if err != nil {
		return nil, err
	}
	if g.interim, err = cs.InterimTranscriptHash(nil, tag); err != nil {
		return nil, err
	}
	g.keys = newSecretTree(cs, tree.Size(), g.schedule.EncryptionSecret)
	g.resumption[0] = g.schedule.ResumptionPSK
	return g, nil
}

// Propose frames a proposal as a handshake message of this epoch and
// remembers it, so that a commit made in this epoch - by g or by
// another member that receives the message - can refer to it by
// reference.
func (g *Group) Propose(p *Proposal) (*Message, error) {
	if g.reinit != nil {
		return nil, ErrReinitialized
	}
	if err := fillPSKNonce(g.CipherSuite, p); err != nil {
		return nil, err
	}
	c := &AuthenticatedContent{
		WireFormat: g.handshakeWireFormat(SenderTypeMember),
		Content: FramedContent{
			GroupID:     g.Context.GroupID,
			Epoch:       g.Context.Epoch,
			Sender:      Sender{Type: SenderTypeMember, LeafIndex: uint32(g.Index)},
			ContentType: ContentTypeProposal,
			Proposal:    p,
		},
		Auth: FramedContentAuthData{ContentType: ContentTypeProposal},
	}
	if err := c.Sign(g.CipherSuite, g.signaturePriv, g.Context.Version, &g.Context); err != nil {
		return nil, err
	}
	if err := g.AddProposal(c); err != nil {
		return nil, err
	}
	return g.frame(c)
}

// fillPSKNonce gives a PreSharedKey proposal that has no psk_nonce a
// fresh one of KDF.Nh random bytes, as RFC 9420, Section 8.4 requires.
// A nonce the caller set is kept if it has that length, and refused
// otherwise, before the proposal is signed.
func fillPSKNonce(cs CipherSuite, p *Proposal) error {
	if p.Type != ProposalTypePreSharedKey || p.PreSharedKey == nil {
		return nil
	}
	id := &p.PreSharedKey.PSK
	if n := len(id.PSKNonce); n != 0 {
		if n != cs.HashSize() {
			return fmt.Errorf("%w: psk_nonce of %d bytes", ErrProposalList, n)
		}
		return nil
	}
	nonce := make([]byte, cs.HashSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	id.PSKNonce = nonce
	return nil
}

// handshakeWireFormat reports how g frames a handshake message from a
// sender of the given type: privately if the client asks for it and
// the sender is a member, publicly otherwise.
func (g *Group) handshakeWireFormat(sender SenderType) WireFormat {
	if !g.client.PublicHandshake && sender == SenderTypeMember {
		return WireFormatPrivateMessage
	}
	return WireFormatPublicMessage
}

// frame wraps the signed handshake content c, sent in g's epoch, in a
// message of c's wire format: a PublicMessage carrying a membership
// tag, or a PrivateMessage encrypted under g's handshake ratchet
// (RFC 9420, Sections 6.2 and 6.3).
func (g *Group) frame(c *AuthenticatedContent) (*Message, error) {
	cs := g.CipherSuite
	if c.WireFormat == WireFormatPrivateMessage {
		r, err := g.keys.ratchet(g.Index, c.Content.ContentType)
		if err != nil {
			return nil, err
		}
		pm, err := c.privateMessage(cs, r, g.schedule.SenderDataSecret, g.client.Padding)
		if err != nil {
			return nil, err
		}
		return &Message{Version: g.Context.Version, WireFormat: WireFormatPrivateMessage, PrivateMessage: pm}, nil
	}
	pm, err := c.PublicMessage(cs, g.schedule.MembershipKey, &g.Context)
	if err != nil {
		return nil, err
	}
	return &Message{Version: g.Context.Version, WireFormat: WireFormatPublicMessage, PublicMessage: pm}, nil
}

// ProposeUpdate proposes leaf as the sender's own new leaf node and
// keeps encPriv, the private half of leaf.EncryptionKey, so that the
// group can follow the commit that applies the proposal. A member
// that proposes an update any other way cannot process that commit:
// the committer encrypts the path secrets to the new key, and only
// the proposer holds the matching private key.
//
// The leaf must have source update and must be signed over the group
// ID and the member's own leaf index; a signature that does not
// verify is reported as [ErrBadSignature]. Its signature key must
// remain unchanged. Use ProposeUpdateKeys to rotate the signature key too.
//
// A commit must not carry its sender's own update, so a member with
// an update outstanding drops it when it commits.
func (g *Group) ProposeUpdate(leaf *LeafNode, encPriv []byte) (*Message, error) {
	return g.ProposeUpdateKeys(leaf, encPriv, g.signaturePriv)
}

// ProposeUpdateKeys proposes a leaf update and retains both private keys.
// The signature key becomes active only in the successor that accepts this
// update. Other groups and prior epochs keep their own signing keys.
func (g *Group) ProposeUpdateKeys(leaf *LeafNode, encPriv, sigPriv []byte) (*Message, error) {
	if leaf.Source != LeafNodeSourceUpdate {
		return nil, ErrBadLeafNodeSource
	}
	// Every receiver checks the signature (RFC 9420, Section 7.3),
	// so a leaf whose signature fails would only be refused.
	if err := leaf.Verify(g.CipherSuite, g.Context.GroupID, g.Index); err != nil {
		return nil, err
	}
	if err := g.client.validateCredentials(RatchetTree{{Type: NodeTypeLeaf, Leaf: leaf}}); err != nil {
		return nil, err
	}
	pub, err := g.CipherSuite.PublicKey(encPriv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pub, leaf.EncryptionKey) {
		return nil, ErrBadTreeKEM
	}
	// Verify possession without depending on the signature key encoding.
	sig, err := g.CipherSuite.SignWithLabel(sigPriv, "UpdateKey", nil)
	if err != nil {
		return nil, err
	}
	if err := g.CipherSuite.VerifyWithLabel(leaf.SignatureKey, "UpdateKey", nil, sig); err != nil {
		return nil, err
	}
	m, err := g.Propose(&Proposal{Type: ProposalTypeUpdate, Update: &Update{LeafNode: *leaf}})
	if err != nil {
		return nil, err
	}
	g.updates[updateKey{string(leaf.EncryptionKey), string(leaf.SignatureKey)}] = updateKeys{bytes.Clone(encPriv), bytes.Clone(sigPriv)}
	return m, nil
}

// Commit ends the epoch. It applies the extra proposals, which are
// carried in the commit itself, along with the proposals g has seen
// in this epoch that are valid and that can be committed with them;
// the others are left out. An invalid extra proposal is an error.
// It returns the group's state in the new epoch, the commit to send
// to the other members, and a welcome for the members the commit
// adds, which is nil if it adds none. g is left unchanged, so that
// if the delivery service accepts a different commit for this epoch
// the member can apply that one instead. See RFC 9420, Section 14.
//
// The commit always updates the committer's direct path, which RFC
// 9420, Section 12.4 requires unless every proposal is an Add.
func (g *Group) Commit(extra []*Proposal) (*Group, *Message, *Message, error) {
	return g.commit(extra, SenderTypeMember)
}

// staged returns the proposals g has been given for this epoch that a
// commit carrying extra may also carry, in a stable order. The extra
// proposals are the committer's own, and an error in them is
// reported; the staged ones came from others, and one that is not
// valid is left out.
//
// RFC 9420, Section 12.2 expects the committer to choose a valid set
// from the proposals it was sent, so no single proposal can keep the
// group from committing. A staged proposal is left behind if it is
// not valid on its own, or if it conflicts with one already chosen:
// the commit's own proposals come first, then removals, so that a
// removal decides over an update of the leaf it removes, then the
// rest, with a Reinit last, since Section 12.2 prefers the other
// proposals to a Reinit that cannot be committed alongside them. A
// commit never carries a proposal for its sender's own leaf either:
// the sender's leaf is replaced by the update path, and a member
// cannot remove itself.
func (g *Group) staged(extra []*Proposal, from Sender) ([]*AuthenticatedContent, error) {
	l := g.Tree.newProposalList(g.Index, &g.Context)
	for _, p := range extra {
		if p.Type == ProposalTypeRemove {
			l.removed[LeafIndex(p.Remove.Removed)] = true
		}
	}
	ctx := g.Context
	now := time.Now()
	stageUpdates := func(tree RatchetTree, gce *GroupContextExtensions) {
		clear(l.updated)
		gceCtx := ctx
		gceCtx.Extensions = gce.Extensions
		for i, ref := range g.updated {
			if i == g.Index || l.removed[i] {
				continue
			}
			c := g.proposals[ref]
			p := proposal{c.Content.Proposal, c.Content.Sender}
			if g.usable(p, tree, &gceCtx, now) == nil {
				l.updated[i] = &p.Update.LeafNode
			}
		}
	}
	for _, p := range extra {
		if p.Type == ProposalTypeGroupContextExtensions {
			t := g.Tree.Clone()
			for i := range l.removed {
				t.Remove(i)
			}
			stageUpdates(t, p.GroupContextExtensions)
		}
		if err := l.add(proposal{p, from}); err != nil {
			return nil, err
		}
		if p.Type == ProposalTypeGroupContextExtensions {
			ctx.Extensions = p.GroupContextExtensions.Extensions
		}
	}

	rank := func(ref string) int {
		switch g.proposals[ref].Content.Proposal.Type {
		case ProposalTypeRemove:
			return 0
		case ProposalTypeGroupContextExtensions:
			return 1 // before the leaves it constrains
		case ProposalTypeReinit:
			return 3
		}
		return 2
	}
	refs := slices.Sorted(maps.Keys(g.proposals))
	slices.SortStableFunc(refs, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })

	// Leaves entering the tree are checked against the tree as the
	// removals leave it, which is the order apply works in.
	var tree RatchetTree
	out := make([]*AuthenticatedContent, 0, len(refs))
	for _, ref := range refs {
		c := g.proposals[ref]
		p := proposal{c.Content.Proposal, c.Content.Sender}
		// Of a leaf's updates, only the latest is committed.
		if i, ok := touchedLeaf(p.Proposal, p.from); ok && p.Type == ProposalTypeUpdate && g.updated[i] != ref {
			continue
		}
		if p.Type != ProposalTypeRemove && tree == nil {
			tree = g.Tree.Clone()
			for i := range l.removed {
				tree.Remove(i)
			}
		}
		if p.Type == ProposalTypeGroupContextExtensions {
			stageUpdates(tree, p.GroupContextExtensions)
		}
		if g.usable(p, tree, &ctx, now) != nil || l.add(p) != nil {
			continue
		}
		if p.Type == ProposalTypeGroupContextExtensions {
			ctx.Extensions = p.GroupContextExtensions.Extensions
		}
		out = append(out, c)
	}
	return out, nil
}

// usable reports why a committer cannot apply the proposal p on its
// own, if it cannot. tree is the tree the leaves p brings in would
// enter, and ctx the group context they would enter it under.
func (g *Group) usable(p proposal, tree RatchetTree, ctx *GroupContext, now time.Time) error {
	cs := g.CipherSuite
	switch p.Type {
	case ProposalTypeAdd:
		kp := &p.Add.KeyPackage
		if kp.CipherSuite != cs {
			return ErrUnsupportedCipherSuite
		}
		if err := kp.Validate(now); err != nil {
			return err
		}
		return tree.validateLeafInGroup(cs, &kp.LeafNode, tree.Size(), ctx, LeafNodeSourceKeyPackage)
	case ProposalTypeUpdate:
		old := g.Tree.Leaf(p.leaf())
		if old == nil || p.from.Type != SenderTypeMember {
			return ErrLeafRange
		}
		n := &p.Update.LeafNode
		if bytes.Equal(old.EncryptionKey, n.EncryptionKey) {
			return ErrDuplicateLeafKey
		}
		return tree.validateLeafInGroup(cs, n, p.leaf(), ctx, LeafNodeSourceUpdate)
	case ProposalTypeRemove:
		if g.Tree.Leaf(LeafIndex(p.Remove.Removed)) == nil {
			return ErrLeafRange
		}
	case ProposalTypePreSharedKey:
		_, err := g.client.pskSecret([]PreSharedKeyID{p.PreSharedKey.PSK}, g)
		return err
	}
	return nil
}

// commit builds a commit from the proposals g has seen and the extra
// proposals given, as a member or as a new member joining by external
// commit. The two differ in who signs the commit and in how the new
// epoch's init secret is reached, and not in anything below that.
func (g *Group) commit(extra []*Proposal, sender SenderType) (*Group, *Message, *Message, error) {
	if g.reinit != nil {
		return nil, nil, nil, ErrReinitialized
	}
	cs := g.CipherSuite
	for _, p := range extra {
		if err := fillPSKNonce(cs, p); err != nil {
			return nil, nil, nil, err
		}
	}
	commit := &Commit{}
	from := Sender{Type: sender}
	if sender == SenderTypeMember {
		from.LeafIndex = uint32(g.Index)
	}
	proposals := make([]proposal, 0, len(g.proposals)+len(extra))
	if sender == SenderTypeMember {
		staged, err := g.staged(extra, from)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, c := range staged {
			r, err := c.Ref(cs)
			if err != nil {
				return nil, nil, nil, err
			}
			commit.Proposals = append(commit.Proposals, ProposalOrRef{Type: ProposalOrRefTypeReference, Reference: r})
			proposals = append(proposals, proposal{c.Content.Proposal, c.Content.Sender})
		}
	}
	now := time.Now()
	for _, p := range extra {
		// A member must not send a key package that has
		// expired, even though it may receive one.
		if p.Type == ProposalTypeAdd {
			if err := p.Add.KeyPackage.Validate(now); err != nil {
				return nil, nil, nil, err
			}
		}
		commit.Proposals = append(commit.Proposals, ProposalOrRef{Type: ProposalOrRefTypeProposal, Proposal: p})
		proposals = append(proposals, proposal{p, from})
	}
	if sender == SenderTypeNewMemberCommit {
		if err := g.Tree.externalProposalsOK(commit, &g.client.KeyPackage.LeafNode.Credential, g.client.sameIdentity, &g.Context); err != nil {
			return nil, nil, nil, err
		}
	} else if err := g.Tree.validateProposals(proposals, g.Index, &g.Context); err != nil {
		return nil, nil, nil, err
	}

	next := &Group{
		CipherSuite:   cs,
		Context:       g.Context,
		Tree:          g.Tree.Clone(),
		Index:         g.Index,
		client:        g.client,
		signaturePriv: bytes.Clone(g.signaturePriv),
		proposals:     make(map[string]*AuthenticatedContent),
		updates:       make(map[updateKey]updateKeys),
		resumption:    maps.Clone(g.resumption),
		prior:         g.prior,
		resumed:       g.resumed,
	}
	ch, err := next.apply(proposals)
	if err != nil {
		return nil, nil, nil, err
	}
	next.reinit = ch.reinit
	if sender == SenderTypeNewMemberCommit {
		// The joiner takes the leftmost free leaf once the
		// proposals are applied, as the members will place it;
		// a resync's Remove may free a leaf to the left of any
		// that were free before. See RFC 9420, Section 12.4.3.2.
		next.Index = next.Tree.Add(new(g.client.KeyPackage.LeafNode))
		next.Secrets = NewTreeSecrets(next.Index, g.client.EncryptionPriv)
	} else if next.Tree.Leaf(g.Index) == nil {
		return nil, nil, nil, ErrRemoved
	}
	next.Context.Epoch = g.Context.Epoch + 1

	// The update path is built against the provisional group
	// context: the new epoch and tree, but the old transcript hash.
	// Members added by this commit are excluded from it; they
	// receive their path secret in the welcome instead.
	leafSecret := make([]byte, cs.HashSize())
	if _, err := rand.Read(leafSecret); err != nil {
		return nil, nil, nil, err
	}
	path, secrets, commitSecret, err := next.Tree.CreateUpdatePath(cs, next.Index, leafSecret, g.signaturePriv, &next.Context, ch.added)
	if err != nil {
		return nil, nil, nil, err
	}
	commit.Path = path
	next.Secrets = secrets
	if next.Context.TreeHash, err = next.Tree.RootHash(cs); err != nil {
		return nil, nil, nil, err
	}

	// Sign the commit, which the transcript hash then covers, and
	// derive the new epoch's secrets from it.
	c := &AuthenticatedContent{
		WireFormat: g.handshakeWireFormat(sender),
		Content: FramedContent{
			GroupID:     g.Context.GroupID,
			Epoch:       g.Context.Epoch,
			Sender:      from,
			ContentType: ContentTypeCommit,
			Commit:      commit,
		},
		Auth: FramedContentAuthData{ContentType: ContentTypeCommit},
	}
	if err := c.Sign(cs, g.signaturePriv, g.Context.Version, &g.Context); err != nil {
		return nil, nil, nil, err
	}
	if next.Context.ConfirmedTranscriptHash, err = cs.ConfirmedTranscriptHash(g.interim, c); err != nil {
		return nil, nil, nil, err
	}
	pskSecret, err := g.client.pskSecret(ch.psks, g)
	if err != nil {
		return nil, nil, nil, err
	}
	joiner, err := cs.JoinerSecret(g.schedule.InitSecret, commitSecret, &next.Context)
	if err != nil {
		return nil, nil, nil, err
	}
	if next.schedule, err = newKeySchedule(cs, joiner, pskSecret, &next.Context); err != nil {
		return nil, nil, nil, err
	}
	if c.Auth.ConfirmationTag, err = cs.ConfirmationTag(next.schedule.ConfirmationKey, next.Context.ConfirmedTranscriptHash); err != nil {
		return nil, nil, nil, err
	}
	if next.interim, err = cs.InterimTranscriptHash(next.Context.ConfirmedTranscriptHash, c.Auth.ConfirmationTag); err != nil {
		return nil, nil, nil, err
	}
	next.keys = newSecretTree(cs, next.Tree.Size(), next.schedule.EncryptionSecret)
	next.resumption[next.Context.Epoch] = next.schedule.ResumptionPSK

	if err := next.client.validateCredentials(next.Tree); err != nil {
		return nil, nil, nil, err
	}
	msg, err := g.frame(c)
	if err != nil {
		return nil, nil, nil, err
	}

	welcome, err := next.welcome(c.Auth.ConfirmationTag, proposals, ch.added, ch.psks)
	if err != nil {
		return nil, nil, nil, err
	}
	return next, msg, welcome, nil
}

// welcome builds the welcome message for the members a commit added.
// It returns nil if the commit added none. The group info carries the
// ratchet tree, so that a joiner needs nothing but the welcome.
func (g *Group) welcome(confirmationTag []byte, proposals []proposal, added []LeafIndex, psks []PreSharedKeyID) (*Message, error) {
	if len(added) == 0 {
		return nil, nil
	}
	cs := g.CipherSuite
	info := &GroupInfo{
		GroupContext:    g.Context,
		ConfirmationTag: confirmationTag,
		Signer:          uint32(g.Index),
	}
	if err := info.Extensions.Set(ExtensionTypeRatchetTree, &g.Tree); err != nil {
		return nil, err
	}
	if err := info.Sign(g.signaturePriv); err != nil {
		return nil, err
	}
	w := &Welcome{CipherSuite: cs}
	if err := w.SetGroupInfo(g.schedule.WelcomeSecret, info); err != nil {
		return nil, err
	}

	// Each new member gets the path secret of the node where its
	// direct path meets the committer's, and nothing above it.
	keyPackages := make(map[LeafIndex]*KeyPackage)
	for _, p := range proposals {
		if p.Type == ProposalTypeAdd {
			for _, i := range added {
				if leaf := g.Tree.Leaf(i); leaf != nil && keyPackages[i] == nil &&
					string(leaf.EncryptionKey) == string(p.Add.KeyPackage.LeafNode.EncryptionKey) {
					keyPackages[i] = &p.Add.KeyPackage
				}
			}
		}
	}
	for _, i := range added {
		kp := keyPackages[i]
		if kp == nil {
			return nil, ErrUnknownProposal
		}
		ref, err := kp.Ref()
		if err != nil {
			return nil, err
		}
		secrets := &GroupSecrets{JoinerSecret: g.schedule.JoinerSecret, PSKs: psks}
		if secret, ok := g.Secrets.Secrets[commonAncestor(i, g.Index)]; ok {
			secrets.PathSecret = secret
		}
		if err := w.AddMember(ref, kp.InitKey, secrets); err != nil {
			return nil, err
		}
	}
	return &Message{Version: g.Context.Version, WireFormat: WireFormatWelcome, Welcome: w}, nil
}
