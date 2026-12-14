package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/svcprint"
)

type DiscoveredService struct {
	ID       int64     `json:"id"`
	HostID   int64     `json:"host_id"`
	Port     int       `json:"port"`
	Proto    string    `json:"proto"`
	Service  string    `json:"service,omitempty"`
	Version  string    `json:"version,omitempty"`
	Banner   string    `json:"banner,omitempty"`
	LastSeen time.Time `json:"last_seen"`
}

type DiscoveredHost struct {
	ID           int64               `json:"id"`
	EngagementID int64               `json:"engagement_id"`
	Address      string              `json:"address"`
	Hostname     string              `json:"hostname,omitempty"`
	FirstSeen    time.Time           `json:"first_seen"`
	LastSeen     time.Time           `json:"last_seen"`
	Source       string              `json:"source,omitempty"`
	Services     []DiscoveredService `json:"services"`
}

type DiscoveredHosts struct {
	pool *Pool
}

func NewDiscoveredHosts(pool *Pool) *DiscoveredHosts {
	if pool == nil {
		return nil
	}
	return &DiscoveredHosts{pool: pool}
}

func (d *DiscoveredHosts) UpsertHost(ctx context.Context, engagementID int64, address, hostname, source string) (int64, error) {
	if d == nil {
		return 0, errors.New("discovered hosts store: postgres not configured")
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return 0, errors.New("address is required")
	}
	const q = `
		INSERT INTO harness.discovered_hosts (engagement_id, address, hostname, source, last_seen)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (engagement_id, address) DO UPDATE SET
			last_seen = now(),
			hostname  = CASE WHEN EXCLUDED.hostname <> '' THEN EXCLUDED.hostname ELSE harness.discovered_hosts.hostname END,
			source    = CASE WHEN EXCLUDED.source   <> '' THEN EXCLUDED.source   ELSE harness.discovered_hosts.source   END
		RETURNING id`
	var id int64
	if err := d.pool.QueryRow(ctx, q, engagementID, address, hostname, source).Scan(&id); err != nil {
		return 0, fmt.Errorf("upsert discovered host %q: %w", address, err)
	}
	return id, nil
}

func (d *DiscoveredHosts) UpsertService(ctx context.Context, hostID int64, port int, proto, service, version, banner string) (int64, error) {
	if d == nil {
		return 0, errors.New("discovered hosts store: postgres not configured")
	}
	proto = strings.TrimSpace(proto)
	if proto == "" {
		proto = "tcp"
	}
	// The product is read from what this sighting says; one that says
	// nothing keeps the earlier reading.
	svc, _ := svcprint.Normalize(version, banner)
	const q = `
		INSERT INTO harness.discovered_services (host_id, port, proto, service, version, banner, product, product_version, product_distro, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
		ON CONFLICT (host_id, port, proto) DO UPDATE SET
			service   = CASE WHEN EXCLUDED.service <> '' THEN EXCLUDED.service ELSE harness.discovered_services.service END,
			version   = CASE WHEN EXCLUDED.version <> '' THEN EXCLUDED.version ELSE harness.discovered_services.version END,
			banner    = CASE WHEN EXCLUDED.banner  <> '' THEN EXCLUDED.banner  ELSE harness.discovered_services.banner  END,
			product         = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product         ELSE harness.discovered_services.product         END,
			product_version = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product_version ELSE harness.discovered_services.product_version END,
			product_distro  = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product_distro  ELSE harness.discovered_services.product_distro  END,
			last_seen = now()
		RETURNING id`
	var id int64
	if err := d.pool.QueryRow(ctx, q, hostID, port, proto, service, version, banner, svc.Product, svc.Version, svc.Distro).Scan(&id); err != nil {
		return 0, fmt.Errorf("upsert discovered service %d/%s on host %d: %w", port, proto, hostID, err)
	}
	return id, nil
}

func (d *DiscoveredHosts) ListByEngagement(ctx context.Context, engagementID int64) ([]DiscoveredHost, error) {
	if d == nil {
		return nil, errors.New("discovered hosts store: postgres not configured")
	}

	const hostsQ = `
		SELECT id, engagement_id, address, hostname, first_seen, last_seen, source
		FROM harness.discovered_hosts
		WHERE engagement_id = $1
		ORDER BY last_seen DESC, id DESC`
	rows, err := d.pool.Query(ctx, hostsQ, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list discovered hosts: %w", err)
	}
	defer rows.Close()

	hosts := make([]DiscoveredHost, 0)
	byID := make(map[int64]int)
	for rows.Next() {
		var h DiscoveredHost
		if err := rows.Scan(&h.ID, &h.EngagementID, &h.Address, &h.Hostname, &h.FirstSeen, &h.LastSeen, &h.Source); err != nil {
			return nil, fmt.Errorf("scan discovered host: %w", err)
		}
		h.Services = make([]DiscoveredService, 0)
		byID[h.ID] = len(hosts)
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list discovered hosts rows: %w", err)
	}
	if len(hosts) == 0 {
		return hosts, nil
	}

	const svcQ = `
		SELECT s.id, s.host_id, s.port, s.proto, s.service, s.version, s.banner, s.last_seen
		FROM harness.discovered_services s
		JOIN harness.discovered_hosts h ON h.id = s.host_id
		WHERE h.engagement_id = $1
		ORDER BY s.host_id, s.port, s.proto`
	svcRows, err := d.pool.Query(ctx, svcQ, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list discovered services: %w", err)
	}
	defer svcRows.Close()

	for svcRows.Next() {
		var s DiscoveredService
		if err := svcRows.Scan(&s.ID, &s.HostID, &s.Port, &s.Proto, &s.Service, &s.Version, &s.Banner, &s.LastSeen); err != nil {
			return nil, fmt.Errorf("scan discovered service: %w", err)
		}
		if idx, ok := byID[s.HostID]; ok {
			hosts[idx].Services = append(hosts[idx].Services, s)
		}
	}
	if err := svcRows.Err(); err != nil {
		return nil, fmt.Errorf("list discovered services rows: %w", err)
	}

	return hosts, nil
}
