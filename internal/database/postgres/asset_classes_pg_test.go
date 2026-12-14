package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"tester-harness/internal/assets"
	"tester-harness/internal/sandbox"
)

func assetClass(c assets.Criticality, hosts ...string) assets.Class {
	return assets.Class{Match: sandbox.Targets{Hostnames: hosts}, Criticality: c}
}

func TestAssetClassesPerEngagementAndTarget(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	store := NewAssetClasses(f.pool)
	eng := f.start(t, "assets", EngagementInProgress)
	if !eng.TargetID.Valid {
		t.Fatal("the fixture engagement has no target")
	}
	target := eng.TargetID.UUID

	if rows, err := store.ForEngagement(ctx, eng.ID); err != nil || len(rows) != 0 {
		t.Fatalf("no classes yet = %v, %v", rows, err)
	}
	durable := assets.Class{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}}, Criticality: assets.CrownJewel,
		DataClasses: []string{"pii", "pci"}, AvailabilitySensitive: true, Note: "billing database"}
	if rows, err := store.ReplaceForTarget(ctx, target, []assets.Class{durable}); err != nil || len(rows) != 1 || rows[0].EngagementID != nil ||
		rows[0].TargetID.UUID != target || rows[0].CreatedBy != AssetsByOperator || rows[0].Note != "billing database" || len(rows[0].DataClasses) != 2 {
		t.Fatalf("ReplaceForTarget = %+v, %v", rows, err)
	}
	rows, err := store.ReplaceForEngagement(ctx, eng.ID, []assets.Class{assetClass(assets.High, ".example.com"), assetClass(assets.Low, "lab.test")})
	if err != nil || len(rows) != 3 || rows[0].EngagementID == nil || rows[2].TargetID.UUID != target {
		t.Fatalf("ForEngagement after replacing = %+v, %v", rows, err)
	}
	if c := rows[2]; c.Criticality != assets.CrownJewel || !c.AvailabilitySensitive || c.Match.Hostnames[0] != "db.example.com" {
		t.Errorf("the target's crown jewel did not reach the engagement: %+v", c)
	}

	// Classes a signed RoE installed change only with the RoE.
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.asset_classes (engagement_id, match, criticality, created_by)
		VALUES ($1, '{"hostnames":["roe.example.com"]}', 'high', 'roe:1')`, eng.ID); err != nil {
		t.Fatal(err)
	}
	if rows, err := store.ReplaceForEngagement(ctx, eng.ID, nil); err != nil || len(rows) != 2 || rows[0].CreatedBy != "roe:1" {
		t.Errorf("clearing the operator's classes = %+v, %v", rows, err)
	}
	if _, err := store.ReplaceForEngagement(ctx, eng.ID, []assets.Class{{Criticality: "vital"}}); !errors.Is(err, ErrInvalidAssetClass) {
		t.Errorf("an invalid class = %v", err)
	}
	if _, err := store.ReplaceForTarget(ctx, target, []assets.Class{assetClass(assets.High)}); !errors.Is(err, ErrInvalidAssetClass) {
		t.Errorf("a class matching nothing = %v", err)
	}
	if rows, _ := store.ForTarget(ctx, target); len(rows) != 1 {
		t.Errorf("a refused replace changed the target's classes: %+v", rows)
	}

	if _, err := f.engs.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceForEngagement(ctx, eng.ID, nil); !errors.Is(err, ErrEngagementFinished) {
		t.Errorf("replacing on a finished engagement = %v", err)
	}
	if _, err := store.ForEngagement(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement = %v", err)
	}
	if _, err := store.ForTarget(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown target = %v", err)
	}
	if _, err := store.ReplaceForTarget(ctx, uuid.New(), nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("replace on an unknown target = %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.asset_classes SET match = '"x"' WHERE target_id = $1`, target); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ForTarget(ctx, target); err == nil {
		t.Error("an unreadable stored match was returned")
	}

	var none *AssetClasses
	if NewAssetClasses(nil) != nil {
		t.Error("NewAssetClasses(nil) is not nil")
	}
	for _, err := range []error{
		func() error { _, err := none.ForEngagement(ctx, 1); return err }(),
		func() error { _, err := none.ForTarget(ctx, target); return err }(),
		func() error { _, err := none.ReplaceForEngagement(ctx, 1, nil); return err }(),
		func() error { _, err := none.ReplaceForTarget(ctx, target, nil); return err }(),
	} {
		if err == nil {
			t.Error("nil store succeeded")
		}
	}
}
