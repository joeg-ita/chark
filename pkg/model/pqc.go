package model

import (
	"cmp"
	"slices"
)

// EvidenceLinked is the context of the evidence of code that is in a binary, without a proof
// that something runs it.
const EvidenceLinked = "linked in the binary"

// What a quantum computer means for an asset.
const (
	QuantumVulnerable = "vulnerable" // it breaks it
	QuantumHybrid     = "hybrid"     // it breaks it, but it is only used together with a resistant one
	QuantumResistant  = "resistant"  // no attack that matters is known
	QuantumWeak       = "weak"       // it is weak already, without a quantum computer
	QuantumUnknown    = "unknown"
)

// Status of an asset for a profile, from the worst.
const (
	PQCDisallowed = "disallowed" // not allowed any more
	PQCDeprecated = "deprecated" // allowed, with a risk to accept
	PQCTransition = "transition" // allowed until a date
	PQCUnknown    = "unknown"    // too little is known of the asset
	PQCAcceptable = "acceptable"
)

// PQCStatuses in order, from the worst.
var PQCStatuses = []string{PQCDisallowed, PQCDeprecated, PQCTransition, PQCUnknown, PQCAcceptable}

// PQC is the readiness for post-quantum cryptography. The dates are like "2030-12-31", the
// last day on which something is allowed.
type PQC struct {
	AsOf     string       `json:"asOf"` // the day of the statuses
	Profiles []PQCProfile `json:"profiles"`
	Assets   []PQCAsset   `json:"assets,omitempty"`
	// Libraries that offer algorithms that a quantum computer breaks.
	Libraries []PQCLibrary `json:"libraries,omitempty"`
	Plan      []PQCStep    `json:"plan,omitempty"`
	// Context is what the project declares about its cryptography, and whether it counts here.
	Context []PQCContext `json:"context,omitempty"`
}

// States of a declaration.
const (
	ContextApplied      = "applied"
	ContextExpired      = "expired"
	ContextUnmatched    = "unmatched"    // nothing in the target corresponds
	ContextInapplicable = "inapplicable" // the purpose is not one that the asset can have
)

// PQCContext is a declaration of the project about some uses of its cryptography.
type PQCContext struct {
	Document string   `json:"document"`
	Asset    string   `json:"asset"`
	Paths    []string `json:"paths"`
	Purpose  string   `json:"purpose,omitempty"`
	Lifetime string   `json:"lifetime,omitempty"`
	Exposure string   `json:"exposure,omitempty"`
	Reason   string   `json:"reason"`
	Expires  string   `json:"expires"`
	State    string   `json:"state"`
	Places   int      `json:"places,omitempty"` // how many uses it is about
}

// PQCProfile is a set of rules with its origin.
type PQCProfile struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Source  string `json:"source,omitempty"`
	Edition string `json:"edition,omitempty"`
}

// PQCAsset is the assessment of a crypto asset.
type PQCAsset struct {
	Asset   string `json:"asset"` // ID
	Quantum string `json:"quantum"`
	// Linked is set if the only evidence is that the code is in a binary.
	Linked bool `json:"linked,omitempty"`
	// Harmless is set if the project declares that every use of it protects nothing. The status
	// stays what it is.
	Harmless bool `json:"harmless,omitempty"`
	// ActBy is the day after which what it protects would have to stay secret beyond Deadline,
	// by the lifetime that the project declares. It can be in the past.
	ActBy    string `json:"actBy,omitempty"`
	Status   string `json:"status,omitempty"`   // the worst of the verdicts, if any
	Deadline string `json:"deadline,omitempty"` // the first of the verdicts
	// Deprecated is the last day before the first profile deprecates it.
	Deprecated string       `json:"deprecated,omitempty"`
	Verdicts   []PQCVerdict `json:"verdicts,omitempty"`
	Note       string       `json:"note,omitempty"`
}

// PQCVerdict is what a profile says. A profile that does not deal with the asset has none.
type PQCVerdict struct {
	Profile    string `json:"profile"`
	Status     string `json:"status"`
	Deprecated string `json:"deprecated,omitempty"` // the last day before it is
	Deadline   string `json:"deadline,omitempty"`   // the last day before it is disallowed
	Note       string `json:"note,omitempty"`
}

// PQCLibrary says whether a library can take part in the migration.
type PQCLibrary struct {
	Component string `json:"component"` // ID
	// Offers are the resistant algorithms of this version, Upgrades those of later ones.
	Offers   []string     `json:"offers,omitempty"`
	Upgrades []PQCUpgrade `json:"upgrades,omitempty"`
}

// PQCUpgrade is a version of a library that adds algorithms.
type PQCUpgrade struct {
	Version    string   `json:"version"`
	Algorithms []string `json:"algorithms"`
}

// PQCStep is something to do in a component.
type PQCStep struct {
	Component string `json:"component"` // ID
	// Module is the directory of the files, one of Metadata.Modules, if the component is the target.
	Module string   `json:"module,omitempty"`
	Kind   string   `json:"kind"`   // key-establishment, signature, certificate, ...
	Assets []string `json:"assets"` // IDs
	// Libraries are the IDs of the components that the code calls for these assets, if known.
	Libraries  []string `json:"libraries,omitempty"`
	Status     string   `json:"status,omitempty"`
	Deadline   string   `json:"deadline,omitempty"`
	Deprecated string   `json:"deprecated,omitempty"`
	// Classical is set for what is weak or disallowed regardless of quantum computers.
	Classical bool `json:"classical,omitempty"`
	Linked    bool `json:"linked,omitempty"`
	// Harmless, ActBy and Exposure come from what the project declares: see PQCAsset. A step has
	// either only harmless uses or none.
	Harmless bool     `json:"harmless,omitempty"`
	ActBy    string   `json:"actBy,omitempty"`
	Exposure string   `json:"exposure,omitempty"`
	Action   string   `json:"action"`
	How      []string `json:"how,omitempty"`
	// Ready are the IDs of the libraries that have what the step asks for: only the code is to
	// change. Upgrades are the versions of the others that would.
	Ready    []string         `json:"ready,omitempty"`
	Upgrades []PQCStepUpgrade `json:"upgrades,omitempty"`
}

// PQCStepUpgrade is a version of a library that has what a step asks for.
type PQCStepUpgrade struct {
	Component string `json:"component"` // ID
	Version   string `json:"version"`
}

// Asset returns the assessment of an asset, or nil.
func (p *PQC) Asset(id string) *PQCAsset {
	if p == nil {
		return nil
	}
	for i := range p.Assets {
		if p.Assets[i].Asset == id {
			return &p.Assets[i]
		}
	}
	return nil
}

// ComparePQC orders by urgency: first what is worse, then what has the nearest deadline.
func ComparePQC(statusA, deadlineA, statusB, deadlineB string) int {
	rank := func(s string) int {
		if i := slices.Index(PQCStatuses, s); i >= 0 {
			return i
		}
		return len(PQCStatuses)
	}
	return cmp.Or(cmp.Compare(rank(statusA), rank(statusB)), cmp.Compare(cmp.Or(deadlineA, "9999"), cmp.Or(deadlineB, "9999")))
}
