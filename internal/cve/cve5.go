package cve

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/vercmp"
)

type cve5Record struct {
	Metadata struct {
		ID        string `json:"cveId"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
		Updated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cve5Container   `json:"cna"`
		ADP []cve5Container `json:"adp"`
	} `json:"containers"`
}

type cve5Container struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Affected []struct {
		Vendor        string        `json:"vendor"`
		Product       string        `json:"product"`
		PackageName   string        `json:"packageName"`
		CollectionURL string        `json:"collectionURL"`
		DefaultStatus string        `json:"defaultStatus"`
		Versions      []cve5Version `json:"versions"`
	} `json:"affected"`
	Metrics []map[string]json.RawMessage `json:"metrics"`
}

type cve5Version struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	VersionType     string `json:"versionType"`
}

// cvssKinds are the CVE 5 metric keys read, in order of preference.
var cvssKinds = []string{"cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"}

// parseCVE5 reads a CVE JSON 5 record. The CNA's container says what is
// affected; metrics come from the CNA and then from each ADP, the first
// score of each kind kept.
func parseCVE5(raw json.RawMessage) (Record, bool, error) {
	var c cve5Record
	if err := json.Unmarshal(raw, &c); err != nil {
		return Record{}, false, fmt.Errorf("cve5: %w", err)
	}
	if !cveID.MatchString(c.Metadata.ID) || c.Metadata.State == "REJECTED" {
		return Record{}, false, nil
	}
	cna := c.Containers.CNA
	summary := cna.Title
	for _, d := range cna.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			summary = d.Value
			break
		}
	}
	rec := Record{ID: c.Metadata.ID, SourceID: c.Metadata.ID, Summary: summarize(summary),
		Published: parseTime(c.Metadata.Published), Modified: parseTime(c.Metadata.Updated)}
	seen := map[string]bool{}
	for _, container := range append([]cve5Container{cna}, c.Containers.ADP...) {
		for _, m := range container.Metrics {
			for _, kind := range cvssKinds {
				raw, ok := m[kind]
				if !ok || seen[kind] {
					continue
				}
				var metric struct {
					BaseScore    *float64 `json:"baseScore"`
					VectorString string   `json:"vectorString"`
				}
				if json.Unmarshal(raw, &metric) == nil && (metric.BaseScore != nil || metric.VectorString != "") {
					seen[kind] = true
					rec.Severities = append(rec.Severities, Severity{Kind: strings.ToLower(kind), Score: metric.BaseScore, Vector: metric.VectorString})
				}
			}
		}
	}
	for _, a := range cna.Affected {
		product := strings.TrimSpace(a.Product)
		if product == "" {
			product = strings.TrimSpace(a.PackageName)
		}
		if product == "" || strings.EqualFold(product, "n/a") {
			rec.Unordered++
			continue
		}
		var alts []string
		unaffected := 0
		for _, v := range a.Versions {
			if v.Status != "affected" {
				unaffected++
				continue
			}
			c, ok := cve5Constraint(v)
			if !ok {
				rec.Unordered++
				continue
			}
			alts = append(alts, c)
		}
		if a.DefaultStatus == "affected" && unaffected > 0 {
			// Every version but those listed: not a range this model holds.
			rec.Unordered++
			continue
		}
		if len(alts) == 0 {
			continue
		}
		slices.Sort(alts)
		vendor := strings.TrimSpace(a.Vendor)
		if strings.EqualFold(vendor, "n/a") {
			vendor = ""
		}
		rec.Affected = append(rec.Affected, Affected{Vendor: vendor, Product: product, Constraint: strings.Join(slices.Compact(alts), " || ")})
	}
	return rec, true, nil
}

// cve5Constraint is an affected CVE 5 version entry as a comparator list: a
// version alone, or from it (unless it is 0 or *) up to lessThan or
// lessThanOrEqual. A git entry, or one whose versions cannot be ordered,
// gives none.
func cve5Constraint(v cve5Version) (string, bool) {
	if v.VersionType == "git" {
		return "", false
	}
	from := strings.TrimSpace(v.Version)
	open := from == "" || from == "0" || from == "*"
	var c string
	switch {
	case v.LessThan != "" && v.LessThan != "*":
		c = "< " + v.LessThan
	case v.LessThanOrEqual != "" && v.LessThanOrEqual != "*":
		c = "<= " + v.LessThanOrEqual
	case v.LessThan == "*" || v.LessThanOrEqual == "*":
		if open {
			return "*", true
		}
		c = ""
	default:
		if open {
			return "", false
		}
		c = "= " + from
		open = true
	}
	if !open {
		if c == "" {
			c = ">= " + from
		} else {
			c = ">= " + from + ", " + c
		}
	}
	r, err := vercmp.ParseConstraint(c)
	if err != nil {
		return "", false
	}
	return r.String(), true
}
