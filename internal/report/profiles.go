package report

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ProfileTechnical is the whole report, for the testers and the team fixing
// the findings. It is the default profile.
const ProfileTechnical = "technical"

// ErrUnknownProfile is returned when a report is asked for a profile there is
// no built-in for.
var ErrUnknownProfile = errors.New("report: unknown profile")

// ErrProfileArguments is a report built with arguments its profile does not
// take, or without one it needs.
var ErrProfileArguments = errors.New("report: profile and arguments disagree")

// A section writes one part of a Markdown report.
type section func(b *strings.Builder, rep Report)

// A profile is the report one audience reads: its sections, in order.
type profile struct {
	// view narrows the report to what the audience reads, in either format;
	// nil keeps all of it.
	view     func(Report) Report
	sections []section
	// oneFinding is a profile that reports the one finding the report was
	// built for; advisory one that takes the operator's part of an advisory.
	oneFinding, advisory bool
}

// profiles are the built-in profiles, by name.
var profiles = map[string]profile{
	ProfileTechnical: {sections: []section{
		writeTitle,
		writeAuthorization,
		writeRoE,
		writeDeviations,
		writeCheckpoints,
		writeAttempts,
		writeAgents,
		writeExecutiveSummary,
		writeRetest,
		writeAssetContext,
		writeMethodology,
		writeScope,
		writeHostsAndServices,
		writeFindings,
		writeEvidenceAppendix,
		writeConclusion,
	}},
	ProfileExec: {view: execView, sections: []section{
		writeTitle,
		writeAuthorizationBrief,
		writeSummaryBrief,
		writeActNow,
		writeVerifiedFixed,
		writeRemaining,
		writeConclusion,
	}},
	ProfileBounty: {view: bountyView, oneFinding: true, sections: []section{
		writeSubmissionHead,
		writeSubmissionSteps,
		writeSubmissionImpact,
		writeBeforeSubmitting,
	}},
	ProfileDisclosure: {view: disclosureView, advisory: true, sections: []section{
		writeAdvisoryHead,
		writeAdvisories,
		writeTimeline,
		writeCredits,
	}},
	ProfileTicket: {view: ticketView, oneFinding: true, sections: []section{writeTicket}},
	ProfileDetection: {view: detectionView, sections: []section{
		writeTitle,
		writeAuthorizationBrief,
		writeDetectionSummary,
		writeCoverage,
		writeDetectionGaps,
		writeValidation,
	}},
}

// lookupProfile returns the named profile; no name is the technical one.
func lookupProfile(name string) (profile, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		key = ProfileTechnical
	}
	p, ok := profiles[key]
	if !ok {
		return profile{}, fmt.Errorf("%w %q (have %s)", ErrUnknownProfile, name, strings.Join(profileNames(), ", "))
	}
	return p, nil
}

func profileNames() []string { return slices.Sorted(maps.Keys(profiles)) }

// apply narrows rep to what the profile's audience reads.
func (p profile) apply(rep Report) (Report, error) {
	switch {
	case p.oneFinding && rep.Submission == nil:
		return Report{}, fmt.Errorf("%w: this profile reports one finding: name it with finding_id", ErrProfileArguments)
	case !p.oneFinding && rep.Submission != nil:
		return Report{}, fmt.Errorf("%w: finding_id names one finding, which only a one-finding profile reports", ErrProfileArguments)
	case !p.advisory && rep.Advisory != nil:
		return Report{}, fmt.Errorf("%w: timeline, credits and withhold_poc are for the disclosure profile", ErrProfileArguments)
	case p.view == nil:
		return rep, nil
	}
	return p.view(rep), nil
}

// ForProfile is rep as the named profile renders it in JSON: narrowed to what
// its audience reads. No name is ProfileTechnical, the whole report.
func ForProfile(rep Report, name string) (Report, error) {
	p, err := lookupProfile(name)
	if err != nil {
		return Report{}, err
	}
	return p.apply(rep)
}
