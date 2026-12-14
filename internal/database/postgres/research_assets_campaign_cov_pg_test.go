package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestCampaignTechniquesCov(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewCampaignTechniques(nil) != nil {
		t.Error("NewCampaignTechniques(nil) should be nil")
	}
	var nilStore *CampaignTechniques
	if _, err := nilStore.Add(ctx, 1, []string{"T1190"}, "", ""); err == nil {
		t.Error("Add nil")
	}
	if err := nilStore.Remove(ctx, 1, "T1190"); err == nil {
		t.Error("Remove nil")
	}
	if _, err := nilStore.List(ctx, 1); err == nil {
		t.Error("List nil")
	}
	if _, err := nilStore.IDs(ctx, 1); err == nil {
		t.Error("IDs nil")
	}

	closed := NewCampaignTechniques(covbClosedPool(t))
	if _, err := closed.Add(ctx, 1, []string{"T1190"}, "", ""); err == nil || !strings.Contains(err.Error(), "add campaign technique") {
		t.Errorf("Add closed = %v", err)
	}
	if err := closed.Remove(ctx, 1, "T1190"); err == nil {
		t.Error("Remove closed")
	}
	if _, err := closed.List(ctx, 1); err == nil {
		t.Error("List closed")
	}
	if _, err := closed.IDs(ctx, 1); err == nil {
		t.Error("IDs closed")
	}

	pool, _, eng := covbEngagement(t, "campaign")
	s := NewCampaignTechniques(pool)
	if _, err := s.Add(ctx, eng.ID, nil, "", ""); err == nil {
		t.Error("no ids should fail")
	}
	if _, err := s.Add(ctx, eng.ID, []string{"zzz"}, "", ""); err == nil || !strings.Contains(err.Error(), "campaign:") {
		t.Errorf("bad id = %v", err)
	}
	if _, err := s.Add(ctx, eng.ID, []string{" "}, "", ""); err == nil {
		t.Error("blank id should fail")
	}
	if _, err := s.Add(ctx, 424242, []string{"T1190"}, "", ""); err == nil {
		t.Error("unknown engagement should fail")
	}

	got, err := s.Add(ctx, eng.ID, []string{"t1190", "T1190", "T1059"}, " first ", " op ")
	if err != nil || len(got) != 2 || got[0].ATTCKTechniqueID != "T1059" || got[0].Rationale != "first" || got[0].AddedBy != "op" || got[0].TechniqueName == "" {
		t.Fatalf("Add = %+v %v", got, err)
	}
	// An empty rationale keeps the stored one; a new one replaces it.
	if got, _ = s.Add(ctx, eng.ID, []string{"T1190"}, "", ""); got[1].Rationale != "first" {
		t.Errorf("rationale lost: %+v", got)
	}
	if got, _ = s.Add(ctx, eng.ID, []string{"T1190"}, "second", ""); got[1].Rationale != "second" {
		t.Errorf("rationale not replaced: %+v", got)
	}
	ids, err := s.IDs(ctx, eng.ID)
	if err != nil || len(ids) != 2 || ids[0] != "T1059" {
		t.Errorf("IDs = %v %v", ids, err)
	}

	if err := s.Remove(ctx, eng.ID, ""); err == nil {
		t.Error("blank remove should fail")
	}
	if err := s.Remove(ctx, eng.ID, "t1059"); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.IDs(ctx, eng.ID); len(ids) != 1 {
		t.Errorf("after remove = %v", ids)
	}
}

func TestOSINTAssetsCov(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewOSINTAssets(nil) != nil {
		t.Error("NewOSINTAssets(nil) should be nil")
	}
	var nilStore *OSINTAssets
	if _, err := nilStore.Upsert(ctx, 1, "k", "v", ""); err == nil {
		t.Error("Upsert nil")
	}
	if _, err := nilStore.ListByEngagement(ctx, 1, ""); err == nil {
		t.Error("List nil")
	}
	if _, err := nilStore.CountsByKind(ctx, 1); err == nil {
		t.Error("Counts nil")
	}
	closed := NewOSINTAssets(covbClosedPool(t))
	if _, err := closed.Upsert(ctx, 1, "k", "v", ""); err == nil {
		t.Error("Upsert closed")
	}
	if _, err := closed.ListByEngagement(ctx, 1, ""); err == nil {
		t.Error("List closed")
	}
	if _, err := closed.CountsByKind(ctx, 1); err == nil {
		t.Error("Counts closed")
	}

	pool, _, eng := covbEngagement(t, "osint")
	s := NewOSINTAssets(pool)
	if _, err := s.Upsert(ctx, 0, "k", "v", ""); err == nil {
		t.Error("engagement required")
	}
	if _, err := s.Upsert(ctx, eng.ID, " ", "v", ""); err == nil {
		t.Error("kind required")
	}
	if _, err := s.Upsert(ctx, eng.ID, "k", " ", ""); err == nil {
		t.Error("value required")
	}

	id1, err := s.Upsert(ctx, eng.ID, "subdomain", " a.example.com ", "crt")
	if err != nil {
		t.Fatal(err)
	}
	// A repeat keeps the id and only replaces the source when one is given.
	if id, _ := s.Upsert(ctx, eng.ID, "subdomain", "a.example.com", ""); id != id1 {
		t.Errorf("repeat id = %d, want %d", id, id1)
	}
	if _, err := s.Upsert(ctx, eng.ID, "email", "ops@example.com", ""); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListByEngagement(ctx, eng.ID, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("all = %+v %v", all, err)
	}
	subs, _ := s.ListByEngagement(ctx, eng.ID, " subdomain ")
	if len(subs) != 1 || subs[0].Value != "a.example.com" || subs[0].Source != "crt" {
		t.Errorf("subdomains = %+v", subs)
	}
	if _, err := s.Upsert(ctx, eng.ID, "subdomain", "a.example.com", "other"); err != nil {
		t.Fatal(err)
	}
	if subs, _ = s.ListByEngagement(ctx, eng.ID, "subdomain"); subs[0].Source != "other" {
		t.Errorf("source not refreshed: %+v", subs)
	}
	counts, err := s.CountsByKind(ctx, eng.ID)
	if err != nil || counts["subdomain"] != 1 || counts["email"] != 1 {
		t.Errorf("counts = %v %v", counts, err)
	}
}

func TestResearchNotesCov(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewResearchNotes(nil) != nil {
		t.Error("NewResearchNotes(nil) should be nil")
	}
	var nilStore *ResearchNotes
	if _, err := nilStore.Append(ctx, ResearchNote{}); err == nil {
		t.Error("Append nil")
	}
	if _, err := nilStore.List(ctx, 1, ""); err == nil {
		t.Error("List nil")
	}
	closed := NewResearchNotes(covbClosedPool(t))
	if _, err := closed.Append(ctx, ResearchNote{EngagementID: 1, Body: "b"}); err == nil {
		t.Error("Append closed")
	}
	if _, err := closed.List(ctx, 1, ""); err == nil {
		t.Error("List closed")
	}

	pool, _, eng := covbEngagement(t, "notes")
	s := NewResearchNotes(pool)
	if _, err := s.Append(ctx, ResearchNote{Body: "b"}); err == nil {
		t.Error("engagement required")
	}
	if _, err := s.Append(ctx, ResearchNote{EngagementID: eng.ID, Body: " "}); err == nil {
		t.Error("body required")
	}
	if _, err := s.Append(ctx, ResearchNote{EngagementID: eng.ID, Body: "default topic"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(ctx, ResearchNote{EngagementID: eng.ID, Topic: " infra ", Heading: "h", Body: "first", Source: "s"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(ctx, ResearchNote{EngagementID: eng.ID, Topic: "infra", Body: "second"}); err != nil {
		t.Fatal(err)
	}
	all, err := s.List(ctx, eng.ID, "")
	if err != nil || len(all) != 3 || all[0].Topic != "general" || all[1].Body != "first" || all[1].Heading != "h" || all[1].Source != "s" || all[2].Body != "second" {
		t.Errorf("all = %+v %v", all, err)
	}
	infra, _ := s.List(ctx, eng.ID, " infra ")
	if len(infra) != 2 {
		t.Errorf("infra = %+v", infra)
	}
}
