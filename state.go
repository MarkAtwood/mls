package mls

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"time"
)

// MaxGroupStateSize bounds the private local state encoding. It is not an MLS
// wire message. State holds secret keys and must be encrypted before storage.
const MaxGroupStateSize = 8 << 20

const (
	stateFormatVersion = 1
	maxStateLeaves     = 1024
	maxStateEpochs     = 1024
)

// ErrUnsupportedState reports a group state the private codec cannot preserve.
// Resumed, branched, or reinitialized groups must not be silently flattened.
var ErrUnsupportedState = errors.New("mls: unsupported private group state")

// ErrInvalidState reports a malformed or inconsistent private group state.
var ErrInvalidState = errors.New("mls: invalid private group state")

// ErrStateTooLarge reports state exceeding the codec's byte or collection bounds.
var ErrStateTooLarge = errors.New("mls: private group state exceeds bounds")

// StateHooks supplies application callbacks when restoring state. Functions are
// never serialized. Restore validates current credentials with ValidateCredential
// when supplied; applications must restore the same authorization policy.
type StateHooks struct {
	PSK                func(PreSharedKeyID) ([]byte, error)
	ExternalProposal   func(*AuthenticatedContent) error
	SameIdentity       func(*Credential, *Credential) bool
	ValidateCredential func(*Credential, SignaturePublicKey) error
}

type privateClient struct {
	CipherSuite     CipherSuite
	KeyPackage      []byte
	InitPriv        []byte
	EncryptionPriv  []byte
	SignaturePriv   []byte
	Padding         int
	PublicHandshake bool
	ReuseKeyPackage bool
}

type privateSchedule struct {
	CipherSuite        CipherSuite
	JoinerSecret       []byte
	WelcomeSecret      []byte
	EpochSecret        []byte
	SenderDataSecret   []byte
	EncryptionSecret   []byte
	ExporterSecret     []byte
	ExternalSecret     []byte
	ConfirmationKey    []byte
	MembershipKey      []byte
	ResumptionPSK      []byte
	EpochAuthenticator []byte
	InitSecret         []byte
}

type privateRatchet struct {
	Secret     []byte
	Generation uint32
	Skipped    map[uint32]privateKeyNonce
}

type privateKeyNonce struct {
	Key   []byte
	Nonce []byte
}

type privateLeafRatchets struct {
	Handshake   privateRatchet
	Application privateRatchet
}

type privateUpdate struct {
	Encryption []byte
	Signature  []byte
}

type privateGroup struct {
	Format        int
	CipherSuite   CipherSuite
	Context       []byte
	Tree          []byte
	Index         LeafIndex
	Secrets       *TreeSecrets
	Client        privateClient
	Schedule      privateSchedule
	SignaturePriv []byte
	Interim       []byte
	TreeSecrets   map[NodeIndex][]byte
	Ratchets      map[LeafIndex]privateLeafRatchets
	Proposals     map[string][]byte
	Updated       map[LeafIndex]string
	Updates       map[string]privateUpdate
	Resumption    map[uint64][]byte
}

// MarshalState encodes g's complete supported private state in format
// version 1, including consumed ratchets, skipped keys, staged proposals,
// and staged update keys.
//
// The encoded state is bounded by [MaxGroupStateSize] bytes, at most
// maxStateLeaves (1024) leaves, at most maxStateEpochs (1024) retained
// resumption epochs, and the package proposal limits (1024 total, 64 per
// sender); exceeding these bounds returns [ErrStateTooLarge]. Groups with
// uncommitted prior, resumed, or reinit state cannot be serialized and
// return [ErrUnsupportedState].
//
// The returned bytes contain private keys and are neither encrypted nor
// safe to publish. Do not restore an older copy or open copies
// concurrently: doing so can reuse keys. As with other [Group] methods,
// calls must be serialized by the application.
func (g *Group) MarshalState() ([]byte, error) {
	if err := g.checkPrivateState(); err != nil {
		return nil, err
	}
	d := privateGroup{
		Format:      stateFormatVersion,
		CipherSuite: g.CipherSuite,
		Index:       g.Index,
		Secrets:     g.Secrets,
		Client: privateClient{
			CipherSuite:     g.client.CipherSuite,
			InitPriv:        g.client.InitPriv,
			EncryptionPriv:  g.client.EncryptionPriv,
			SignaturePriv:   g.client.SignaturePriv,
			Padding:         g.client.Padding,
			PublicHandshake: g.client.PublicHandshake,
			ReuseKeyPackage: g.client.ReuseKeyPackage,
		},
		Schedule:      privateSchedule(*g.schedule),
		SignaturePriv: g.signaturePriv,
		Interim:       g.interim,
		TreeSecrets:   g.keys.secrets,
		Ratchets:      make(map[LeafIndex]privateLeafRatchets),
		Proposals:     make(map[string][]byte),
		Updated:       g.updated,
		Updates:       make(map[string]privateUpdate),
		Resumption:    g.resumption,
	}
	var err error
	if d.Context, err = Marshal(&g.Context); err != nil {
		return nil, err
	}
	if d.Tree, err = Marshal(&g.Tree); err != nil {
		return nil, err
	}
	if d.Client.KeyPackage, err = Marshal(g.client.KeyPackage); err != nil {
		return nil, err
	}
	for i, r := range g.keys.ratchets {
		d.Ratchets[i] = privateLeafRatchets{
			Handshake:   encodeRatchet(r.handshake),
			Application: encodeRatchet(r.application),
		}
	}
	for ref, p := range g.proposals {
		b, err := Marshal(p)
		if err != nil {
			return nil, err
		}
		d.Proposals[ref] = b
	}
	for k, u := range g.updates {
		key := hex.EncodeToString([]byte(k.encryption)) + ":" + hex.EncodeToString([]byte(k.signature))
		d.Updates[key] = privateUpdate{
			Encryption: u.encryption,
			Signature:  u.signature,
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxGroupStateSize {
		return nil, ErrStateTooLarge
	}
	return b, nil
}

func encodeRatchet(r ratchet) privateRatchet {
	out := privateRatchet{
		Secret:     r.secret,
		Generation: r.generation,
		Skipped:    make(map[uint32]privateKeyNonce),
	}
	for g, k := range r.skipped {
		out.Skipped[g] = privateKeyNonce{
			Key:   k.key,
			Nonce: k.nonce,
		}
	}
	return out
}

func decodeRatchet(cs CipherSuite, r privateRatchet) ratchet {
	out := ratchet{
		cs:         cs,
		secret:     r.Secret,
		generation: r.Generation,
		skipped:    make(map[uint32]keyNonce),
	}
	for g, k := range r.Skipped {
		out.skipped[g] = keyNonce{
			key:   k.Key,
			nonce: k.Nonce,
		}
	}
	return out
}

// UnmarshalGroupState restores a format version 1 private group state
// encoded by [Group.MarshalState] with fresh application callbacks from
// hooks.
//
// It enforces the same byte and collection bounds as [Group.MarshalState]
// ([MaxGroupStateSize] bytes, at most maxStateLeaves (1024) leaves, at
// most maxStateEpochs (1024) resumption epochs, and at most 1024 proposals
// with 64 per sender), returning [ErrStateTooLarge] if exceeded and
// [ErrUnsupportedState] for unknown format versions (prior, resumed, and
// reinit groups are not supported). It validates the ratchet tree, key
// schedule, private/public keys (accepting an empty Client.InitPriv after
// Welcome consumption), secret tree coverage, ratchet bounds, staged
// proposals, and credentials.
//
// UnmarshalGroupState cannot detect rollback to an older authentic state;
// persistent callers need exclusive ownership and must forbid backup
// restoration.
func UnmarshalGroupState(data []byte, hooks StateHooks) (*Group, error) {
	if len(data) == 0 || len(data) > MaxGroupStateSize {
		return nil, ErrStateTooLarge
	}
	var d privateGroup
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&d); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidState, err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, ErrInvalidState
	}
	if d.Format != stateFormatVersion {
		return nil, ErrUnsupportedState
	}
	if len(d.TreeSecrets) > 2*maxStateLeaves ||
		len(d.Ratchets) > maxStateLeaves ||
		len(d.Proposals) > maxProposals ||
		len(d.Updated) > maxStateLeaves ||
		len(d.Updates) > maxProposals ||
		len(d.Resumption) > maxStateEpochs {
		return nil, ErrStateTooLarge
	}
	if d.TreeSecrets == nil {
		d.TreeSecrets = make(map[NodeIndex][]byte)
	}
	if d.Secrets != nil && d.Secrets.Secrets == nil {
		d.Secrets.Secrets = make(map[NodeIndex][]byte)
	}
	if d.Updated == nil {
		d.Updated = make(map[LeafIndex]string)
	}
	if d.Resumption == nil {
		d.Resumption = make(map[uint64][]byte)
	}
	g := &Group{
		CipherSuite:   d.CipherSuite,
		Index:         d.Index,
		Secrets:       d.Secrets,
		schedule:      (*keySchedule)(&d.Schedule),
		signaturePriv: d.SignaturePriv,
		interim:       d.Interim,
		proposals:     make(map[string]*AuthenticatedContent),
		updated:       d.Updated,
		updates:       make(map[updateKey]updateKeys),
		resumption:    d.Resumption,
	}
	if err := Unmarshal(d.Context, &g.Context); err != nil {
		return nil, fmt.Errorf("%w: context: %v", ErrInvalidState, err)
	}
	if err := Unmarshal(d.Tree, &g.Tree); err != nil {
		return nil, fmt.Errorf("%w: tree: %v", ErrInvalidState, err)
	}
	c := &Client{
		CipherSuite:        d.Client.CipherSuite,
		KeyPackage:         new(KeyPackage),
		InitPriv:           d.Client.InitPriv,
		EncryptionPriv:     d.Client.EncryptionPriv,
		SignaturePriv:      d.Client.SignaturePriv,
		Padding:            d.Client.Padding,
		PublicHandshake:    d.Client.PublicHandshake,
		ReuseKeyPackage:    d.Client.ReuseKeyPackage,
		PSK:                hooks.PSK,
		ExternalProposal:   hooks.ExternalProposal,
		SameIdentity:       hooks.SameIdentity,
		ValidateCredential: hooks.ValidateCredential,
	}
	if err := Unmarshal(d.Client.KeyPackage, c.KeyPackage); err != nil {
		return nil, fmt.Errorf("%w: key package: %v", ErrInvalidState, err)
	}
	g.client = c
	g.keys = &secretTree{
		cs:       g.CipherSuite,
		n:        g.Tree.Size(),
		secrets:  d.TreeSecrets,
		ratchets: make(map[LeafIndex]*leafRatchets),
	}
	for i, r := range d.Ratchets {
		g.keys.ratchets[i] = &leafRatchets{
			handshake:   decodeRatchet(g.CipherSuite, r.Handshake),
			application: decodeRatchet(g.CipherSuite, r.Application),
		}
	}
	for ref, b := range d.Proposals {
		p := new(AuthenticatedContent)
		if err := Unmarshal(b, p); err != nil {
			return nil, fmt.Errorf("%w: proposal: %v", ErrInvalidState, err)
		}
		g.proposals[ref] = p
	}
	for k, u := range d.Updates {
		encHex, sigHex, ok := strings.Cut(k, ":")
		if !ok {
			return nil, ErrInvalidState
		}
		encPub, err := hex.DecodeString(encHex)
		if err != nil || hex.EncodeToString(encPub) != encHex {
			return nil, ErrInvalidState
		}
		sigPub, err := hex.DecodeString(sigHex)
		if err != nil || hex.EncodeToString(sigPub) != sigHex {
			return nil, ErrInvalidState
		}
		uk := updateKey{encryption: string(encPub), signature: string(sigPub)}
		g.updates[uk] = updateKeys{
			encryption: u.Encryption,
			signature:  u.Signature,
		}
	}
	if err := g.checkPrivateState(); err != nil {
		return nil, err
	}
	if err := g.Tree.verify(g.CipherSuite, &g.Context); err != nil {
		return nil, fmt.Errorf("%w: tree: %v", ErrInvalidState, err)
	}
	if err := c.validateCredentials(g.Tree); err != nil {
		return nil, err
	}
	if err := g.Secrets.Consistent(g.CipherSuite, g.Tree); err != nil {
		return nil, fmt.Errorf("%w: tree private keys: %v", ErrInvalidState, err)
	}
	if err := checkSigningKey(g.CipherSuite, g.signaturePriv, g.Tree.Leaf(g.Index).SignatureKey); err != nil {
		return nil, err
	}
	// The schedule derives from EpochSecret. Its independent fields must agree;
	// joiner/welcome secrets are absent for the initial epoch and retained later.
	expected, err := newEpochSchedule(g.CipherSuite, g.schedule.EpochSecret)
	if err != nil {
		return nil, err
	}
	expected.JoinerSecret = g.schedule.JoinerSecret
	expected.WelcomeSecret = g.schedule.WelcomeSecret
	if !reflect.DeepEqual(expected, g.schedule) {
		return nil, fmt.Errorf("%w: key schedule mismatch", ErrInvalidState)
	}
	if len(c.InitPriv) > 0 {
		if pub, err := g.CipherSuite.PublicKey(c.InitPriv); err != nil || !bytes.Equal(pub, c.KeyPackage.InitKey) {
			return nil, fmt.Errorf("%w: client init key", ErrInvalidState)
		}
	}
	if pub, err := g.CipherSuite.PublicKey(c.EncryptionPriv); err != nil || !bytes.Equal(pub, c.KeyPackage.LeafNode.EncryptionKey) {
		return nil, fmt.Errorf("%w: client leaf key", ErrInvalidState)
	}
	if err := checkSigningKey(g.CipherSuite, c.SignaturePriv, c.KeyPackage.LeafNode.SignatureKey); err != nil {
		return nil, err
	}
	if err := c.KeyPackage.Validate(timeZero); err != nil {
		return nil, fmt.Errorf("%w: key package: %v", ErrInvalidState, err)
	}
	senderCounts := make(map[Sender]int)
	for ref, p := range g.proposals {
		got, err := p.Ref(g.CipherSuite)
		if err != nil ||
			ref != hex.EncodeToString(got) ||
			p.Content.ContentType != ContentTypeProposal ||
			p.Content.Proposal == nil ||
			!bytes.Equal(p.Content.GroupID, g.Context.GroupID) ||
			p.Content.Epoch != g.Epoch() {
			return nil, fmt.Errorf("%w: proposal reference", ErrInvalidState)
		}
		senderCounts[p.Content.Sender]++
		if senderCounts[p.Content.Sender] > maxSenderProposals {
			return nil, fmt.Errorf("%w: too many proposals from one sender", ErrStateTooLarge)
		}
		var signatureKey SignaturePublicKey
		switch p.Content.Sender.Type {
		case SenderTypeMember:
			leaf := g.Tree.Leaf(LeafIndex(p.Content.Sender.LeafIndex))
			if leaf == nil {
				return nil, ErrInvalidState
			}
			signatureKey = leaf.SignatureKey
		case SenderTypeExternal:
			if p.WireFormat != WireFormatPublicMessage || !externalProposalType(p.Content.Proposal.Type) {
				return nil, ErrInvalidState
			}
			sender, err := g.externalSender(p.Content.Sender.SenderIndex)
			if err != nil {
				return nil, ErrInvalidState
			}
			signatureKey = sender.SignatureKey
		case SenderTypeNewMemberProposal:
			if p.WireFormat != WireFormatPublicMessage ||
				p.Content.Proposal.Type != ProposalTypeAdd ||
				p.Content.Proposal.Add == nil {
				return nil, ErrInvalidState
			}
			signatureKey = p.Content.Proposal.Add.KeyPackage.LeafNode.SignatureKey
		default:
			return nil, ErrInvalidState
		}
		if err := p.Verify(g.CipherSuite, signatureKey, g.Context.Version, &g.Context); err != nil {
			return nil, ErrInvalidState
		}
		if p.Content.Sender.Type != SenderTypeMember {
			if c.ExternalProposal != nil {
				if err := c.ExternalProposal(p); err != nil {
					return nil, err
				}
			} else if p.Content.Sender.Type == SenderTypeNewMemberProposal {
				return nil, ErrExternalProposal
			}
		}
		var pendingLeaf *LeafNode
		switch proposal := p.Content.Proposal; proposal.Type {
		case ProposalTypeAdd:
			if proposal.Add == nil {
				return nil, ErrInvalidState
			}
			if err := proposal.Add.KeyPackage.Validate(timeZero); err != nil {
				return nil, ErrInvalidState
			}
			pendingLeaf = &proposal.Add.KeyPackage.LeafNode
		case ProposalTypeUpdate:
			if proposal.Update == nil {
				return nil, ErrInvalidState
			}
			pendingLeaf = &proposal.Update.LeafNode
		}
		if pendingLeaf != nil && c.ValidateCredential != nil {
			if err := c.ValidateCredential(&pendingLeaf.Credential, pendingLeaf.SignatureKey); err != nil {
				return nil, err
			}
		}
	}
	for i, ref := range g.updated {
		p := g.proposals[ref]
		if p == nil ||
			p.Content.Proposal == nil ||
			p.Content.Proposal.Type != ProposalTypeUpdate ||
			p.Content.Sender.Type != SenderTypeMember ||
			LeafIndex(p.Content.Sender.LeafIndex) != i {
			return nil, fmt.Errorf("%w: staged update reference", ErrInvalidState)
		}
	}
	for k, u := range g.updates {
		pub, err := g.CipherSuite.PublicKey(u.encryption)
		if err != nil || string(pub) != k.encryption {
			return nil, fmt.Errorf("%w: staged encryption key", ErrInvalidState)
		}
		var leaf *LeafNode
		for _, p := range g.proposals {
			if p.Content.Proposal.Type == ProposalTypeUpdate &&
				p.Content.Sender.Type == SenderTypeMember &&
				LeafIndex(p.Content.Sender.LeafIndex) == g.Index &&
				string(p.Content.Proposal.Update.LeafNode.EncryptionKey) == k.encryption &&
				string(p.Content.Proposal.Update.LeafNode.SignatureKey) == k.signature {
				leaf = &p.Content.Proposal.Update.LeafNode
				break
			}
		}
		if leaf == nil {
			return nil, fmt.Errorf("%w: orphan staged key", ErrInvalidState)
		}
		if err := checkSigningKey(g.CipherSuite, u.signature, leaf.SignatureKey); err != nil {
			return nil, err
		}
	}
	return g, nil
}

var timeZero time.Time

func checkSigningKey(cs CipherSuite, priv, pub []byte) error {
	sig, err := cs.SignWithLabel(priv, "PrivateStateKey", nil)
	if err != nil {
		return fmt.Errorf("%w: private signing key: %v", ErrInvalidState, err)
	}
	if err := cs.VerifyWithLabel(pub, "PrivateStateKey", nil, sig); err != nil {
		return fmt.Errorf("%w: signing key mismatch", ErrInvalidState)
	}
	return nil
}

func (g *Group) checkPrivateState() error {
	if g == nil {
		return ErrInvalidState
	}
	if g.prior != nil || g.resumed != nil || g.reinit != nil {
		return ErrUnsupportedState
	}
	if _, err := g.CipherSuite.params(); err != nil {
		return err
	}
	if g.client == nil ||
		g.client.KeyPackage == nil ||
		g.schedule == nil ||
		g.Secrets == nil ||
		g.keys == nil ||
		g.Tree.Size() == 0 ||
		g.Index >= g.Tree.Size() ||
		g.Tree.Leaf(g.Index) == nil ||
		g.Secrets.Index != g.Index ||
		g.client.CipherSuite != g.CipherSuite ||
		g.client.KeyPackage.CipherSuite != g.CipherSuite ||
		g.Context.CipherSuite != g.CipherSuite ||
		g.Context.Version != Version10 ||
		g.schedule.CipherSuite != g.CipherSuite ||
		g.keys.cs != g.CipherSuite ||
		g.keys.n != g.Tree.Size() {
		return ErrInvalidState
	}
	if g.Tree.Size() > maxStateLeaves ||
		len(g.resumption) > maxStateEpochs ||
		len(g.proposals) > maxProposals ||
		len(g.updates) > maxProposals ||
		len(g.updated) > maxStateLeaves ||
		len(g.keys.ratchets) > maxStateLeaves ||
		len(g.keys.secrets) > 2*maxStateLeaves ||
		len(g.Secrets.Secrets) > 2*maxStateLeaves ||
		g.client.Padding < 0 ||
		g.client.Padding > 1<<20 {
		return ErrStateTooLarge
	}
	nh := g.CipherSuite.HashSize()
	if len(g.schedule.EpochSecret) != nh || len(g.interim) != nh {
		return ErrInvalidState
	}
	if len(g.schedule.JoinerSecret) != 0 && len(g.schedule.JoinerSecret) != nh {
		return ErrInvalidState
	}
	if len(g.schedule.WelcomeSecret) != 0 && len(g.schedule.WelcomeSecret) != nh {
		return ErrInvalidState
	}
	for epoch, secret := range g.resumption {
		if epoch > g.Epoch() || len(secret) != nh {
			return ErrInvalidState
		}
	}
	if !bytes.Equal(g.resumption[g.Epoch()], g.schedule.ResumptionPSK) {
		return ErrInvalidState
	}
	var coverage [maxStateLeaves]uint8
	estimate := len(g.Tree)*1024 + len(g.proposals)*1024 + len(g.updates)*256
	for node, secret := range g.keys.secrets {
		if node >= NodeIndex(2*g.keys.n-1) || len(secret) != nh {
			return ErrInvalidState
		}
		first, last := leavesUnder(node)
		if last >= g.keys.n {
			return ErrInvalidState
		}
		for i := first; i <= last; i++ {
			coverage[i]++
		}
		estimate += len(secret) + 64
	}
	for i, pair := range g.keys.ratchets {
		if i >= g.keys.n || pair == nil {
			return ErrInvalidState
		}
		coverage[i]++
		for _, r := range []*ratchet{&pair.handshake, &pair.application} {
			if r.cs != g.CipherSuite ||
				len(r.secret) != nh ||
				r.generation == math.MaxUint32 ||
				len(r.skipped) > maxGenerationJump {
				return ErrInvalidState
			}
			for gen, kn := range r.skipped {
				if gen >= r.generation ||
					r.generation-gen > maxGenerationJump ||
					len(kn.key) != g.CipherSuite.AEADKeySize() ||
					len(kn.nonce) != g.CipherSuite.AEADNonceSize() {
					return ErrInvalidState
				}
				estimate += len(kn.key) + len(kn.nonce) + 80
			}
		}
	}
	for i := LeafIndex(0); i < g.keys.n; i++ {
		if coverage[i] != 1 {
			return fmt.Errorf("%w: secret tree coverage", ErrInvalidState)
		}
	}
	if estimate > MaxGroupStateSize/2 {
		return ErrStateTooLarge
	}
	return nil
}
