package mls

import (
	"errors"
	"fmt"
)

// ErrUnknownVariant reports a variant tag outside the ranges this
// package implements: a credential type, proposal type, wire format,
// or similar value from an extension or a future version. Callers
// distinguish it from a malformed encoding, which decoders report as
// [tlssyntax.ErrMalformed], with [errors.Is].
var ErrUnknownVariant = errors.New("mls: unknown variant")

// errUnknown reports a variant tag this package cannot encode or
// decode, such as a credential type outside the registry.
func errUnknown(kind string, v uint64) error {
	return fmt.Errorf("%w: %s %d", ErrUnknownVariant, kind, v)
}

// ErrMissingGroupContext is reported when signing or verifying
// content whose sender type requires the group context, without one.
var ErrMissingGroupContext = errors.New("mls: group context required for this sender type")

// ErrPSKCount is reported when the pre-shared key identifiers and the
// key material given for them do not correspond.
var ErrPSKCount = errors.New("mls: pre-shared key count does not match identifier count")

// ErrNotCommit is reported when a transcript hash is computed over
// content that is not a commit.
var ErrNotCommit = errors.New("mls: content is not a commit")

// ErrConsumed is reported for a secret that the deletion schedule of
// RFC 9420, Section 9.2 has already discarded.
var ErrConsumed = errors.New("mls: secret has already been consumed")

// ErrLeafRange is reported for a leaf index outside the group.
var ErrLeafRange = errors.New("mls: leaf index out of range")

// ErrApplicationNotEncrypted is reported when application data is
// framed as a PublicMessage. RFC 9420, Section 6.2 requires that
// application messages always be encrypted.
var ErrApplicationNotEncrypted = errors.New("mls: application data must be sent as a PrivateMessage")

// ErrBadMembershipTag is reported when the membership tag of a
// PublicMessage does not verify.
var ErrBadMembershipTag = errors.New("mls: membership tag does not verify")

// ErrNotMember is reported when content that only a member may send
// has some other sender type.
var ErrNotMember = errors.New("mls: sender is not a group member")

// ErrBadPadding is reported when the padding of a PrivateMessage is
// not all zero.
var ErrBadPadding = errors.New("mls: padding is not zero")

// ErrBlankParent is reported when a parent hash is computed for a
// node that is blank or is a leaf, which means the tree does not have
// the shape the operation requires.
var ErrBlankParent = errors.New("mls: node is blank or is not a parent")

// ErrPathRequired is reported for a commit that carries no update
// path where RFC 9420, Section 12.4 requires one. Without a path the
// commit secret is all zero, so the epoch it begins is derived
// entirely from secrets the previous epoch's members already hold,
// and a member the commit removes can follow the group.
var ErrPathRequired = errors.New("mls: commit requires an update path")

// ErrGenerationJump is reported for a message whose generation is so
// far ahead of the ratchet that reaching it would cost more than
// losing the message does.
var ErrGenerationJump = errors.New("mls: message generation is too far ahead")

// ErrDuplicateNodeKey is reported for a ratchet tree in which one
// encryption key appears at more than one node. Whoever holds that
// key's private half can read both positions.
var ErrDuplicateNodeKey = errors.New("mls: encryption key appears at more than one node")

// ErrBadUnmergedLeaves is reported for a parent node whose
// unmerged_leaves does not list a set of leaves below it that the
// nodes in between agree on. The list decides a node's resolution,
// and so who a commit encrypts path secrets to.
var ErrBadUnmergedLeaves = errors.New("mls: malformed unmerged leaves")

// ErrEmptyTree is reported for a ratchet tree with no leaves. A group
// always has at least one member, so an empty tree is malformed.
var ErrEmptyTree = errors.New("mls: ratchet tree is empty")

// ErrMalformedTree is reported for a ratchet tree whose array does not
// have the shape of RFC 9420, Section 12.4.3.3: a leaf at an odd
// index or a parent at an even one, a blank last node, or a node past
// the width of the tree.
var ErrMalformedTree = errors.New("mls: malformed ratchet tree")

// ErrBadParentHash is reported when a parent node in a ratchet tree
// cannot be chained back to a leaf by parent hashes, which means it
// was not introduced by a member of the group.
var ErrBadParentHash = errors.New("mls: parent node is not parent-hash valid")

// ErrNotInWelcome is reported when a welcome message carries no
// secrets for the key package it was offered to.
var ErrNotInWelcome = errors.New("mls: welcome message has no secrets for this key package")

// ErrBadTreeKEM is reported for an update path that does not match
// the ratchet tree it is applied to: a wrong number of nodes, or a
// public key that does not match the path secret encrypted under it.
var ErrBadTreeKEM = errors.New("mls: malformed update path")

// ErrNotInPath is reported when an update path carries no path
// secret that the member can decrypt.
var ErrNotInPath = errors.New("mls: no path secret for this member")

// ErrNoRatchetTree is reported when a welcome message carries no
// ratchet_tree extension and the caller supplied no tree.
var ErrNoRatchetTree = errors.New("mls: no ratchet tree")

// ErrBadTreeHash is reported for a ratchet tree that does not match
// the tree hash in the group context that summarizes it.
var ErrBadTreeHash = errors.New("mls: tree hash does not match")

// ErrBadConfirmationTag is reported for a commit or group info whose
// confirmation tag does not match the key schedule.
var ErrBadConfirmationTag = errors.New("mls: confirmation tag does not verify")

// ErrUnknownPSK is reported for a pre-shared key the client cannot
// supply.
var ErrUnknownPSK = errors.New("mls: unknown pre-shared key")

// ErrBadPSKNonce is reported for a welcome message naming a
// pre-shared key whose nonce is not as long as the suite's hash
// output. See RFC 9420, Section 8.4.
var ErrBadPSKNonce = errors.New("mls: psk_nonce has the wrong length")

// ErrUnknownProposal is reported for a proposal that a commit refers
// to but that the member never received.
var ErrUnknownProposal = errors.New("mls: unknown proposal")

// ErrRemoved is reported when a commit removes the member applying it.
var ErrRemoved = errors.New("mls: member was removed from the group")

// ErrNotProposal is reported for content that must be a proposal and
// is not.
var ErrNotProposal = errors.New("mls: content is not a proposal")

// ErrNotForGroup is reported for a message addressed to another group
// or to another epoch of this one.
var ErrNotForGroup = errors.New("mls: message is not for this group and epoch")

// ErrOwnCommit is reported when a member applies a commit it sent
// itself, which it cannot: [Group.Commit] already returned the state
// that commit begins.
var ErrOwnCommit = errors.New("mls: cannot apply one's own commit")

// ErrDuplicateExtension is reported for a list of extensions holding
// more than one extension of the same type, which RFC 9420,
// Section 13.4 forbids.
var ErrDuplicateExtension = errors.New("mls: duplicate extension")

// ErrBadLeafNodeSource is reported for a leaf node whose source is
// not the one its position requires: key_package in a key package,
// update in an Update proposal, commit in an update path.
// See RFC 9420, Section 7.3.
var ErrBadLeafNodeSource = errors.New("mls: wrong leaf node source")

// ErrExpired is reported for a key package used outside the lifetime
// of its leaf node.
var ErrExpired = errors.New("mls: key package has expired")

// ErrDuplicateLeafKey is reported for a leaf node whose encryption or
// signature key is already in use in the group, which RFC 9420,
// Section 7.3 forbids.
var ErrDuplicateLeafKey = errors.New("mls: leaf node key is already in use")

// ErrUnsupportedCapability is reported for a leaf node that does not
// support what it must: an extension it carries, a credential type
// another member uses, or the group's required capabilities.
// See RFC 9420, Section 7.3.
var ErrUnsupportedCapability = errors.New("mls: unsupported capability")

// ErrUnsupportedVersion is reported for a protocol version other than
// mls10.
var ErrUnsupportedVersion = errors.New("mls: unsupported protocol version")

// ErrBadExternalCommit is reported for a commit from a new member
// that does not meet the rules of RFC 9420, Section 12.4.3.2: it must
// carry an update path and exactly one ExternalInit proposal, and it
// must not refer to proposals by reference or carry any proposal but
// ExternalInit, Remove and PreSharedKey.
var ErrBadExternalCommit = errors.New("mls: malformed external commit")

// ErrNoExternalPub is reported for a GroupInfo that an external join
// cannot use because it has no external_pub extension.
var ErrNoExternalPub = errors.New("mls: group info has no external_pub extension")

// ErrProposalList is reported for a commit whose list of proposals
// breaks one of the rules of RFC 9420, Section 12.2. The message says
// which rule.
var ErrProposalList = errors.New("mls: invalid proposal list")

// ErrBadExternalSender is reported for a proposal from outside the
// group that RFC 9420, Section 12.1.8 does not allow: one that names
// no entry in the external_senders extension, that carries a proposal
// type an external sender may not send, or that is encrypted, which a
// non-member cannot do.
var ErrBadExternalSender = errors.New("mls: malformed external proposal")

// ErrNotReinitialized is reported by [Group.Reinitialize] for a group
// whose members have not committed a Reinit proposal.
var ErrNotReinitialized = errors.New("mls: group has not been reinitialized")

// ErrNotResumed is reported by [Client.Resume] for a welcome message
// that does not carry the group it names into a new one, as RFC 9420,
// Sections 11.2 and 11.3 require.
var ErrNotResumed = errors.New("mls: group does not resume the one given")

// ErrReinitialized is reported for a group that has committed a
// Reinit proposal, which ends it: its members move to the group
// [Group.Reinitialize] creates. See RFC 9420, Section 11.2.
var ErrReinitialized = errors.New("mls: group has been reinitialized")

// ErrExternalProposal is reported for a proposal from outside the
// group that the client's [Client.ExternalProposal] did not accept,
// or, with no policy, for a client's request to be added.
var ErrExternalProposal = errors.New("mls: proposal from outside the group not accepted")

// ErrTooManyProposals is reported for a proposal that would take the
// number a group remembers in one epoch past the limit, in all or
// from its sender.
var ErrTooManyProposals = errors.New("mls: too many proposals in one epoch")

// ErrMembership is reported by [Group.Reinitialize] and
// [Group.Branch] for a new group whose members are not the ones RFC
// 9420, Sections 11.2 and 11.3 allow: the old group's members, all of
// them for a reinitialization and some of them for a branch.
var ErrMembership = errors.New("mls: new group's members do not match the old group's")

// ErrSameGroupID is reported by [Group.Branch] for a new group given
// the group ID of the group it branches from. A branch is a new group,
// and RFC 9420, Sections 11 and 12.4.3.1 ask that group IDs be unique.
var ErrSameGroupID = errors.New("mls: new group has the group id of the old one")

// ErrPendingProposals is reported by [Group.Protect] for a group
// holding proposals that no commit has covered yet. RFC 9420,
// Section 12.4 requires a member that has observed a proposal to
// send a commit before it sends application data.
var ErrPendingProposals = errors.New("mls: proposals must be committed before sending application data")
