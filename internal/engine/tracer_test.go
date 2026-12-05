package engine_test

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/Vlad-6894/network_scan/internal/engine"
	"github.com/Vlad-6894/network_scan/internal/model"
	"github.com/Vlad-6894/network_scan/internal/parser"
)

func TestTraceScenarios(t *testing.T) {
	netModel, err := parser.LoadNetwork("../../configs")
	if err != nil {
		t.Fatalf("failed to load configs: %v", err)
	}

	tests := []struct {
		name       string
		src, dst   string
		proto      string
		port       uint16
		wantStatus model.Status
		wantPath   []string
	}{
		{
			name:       "explicit deny SSH on FW1",
			src:        "10.0.1.10",
			dst:        "10.0.3.20",
			proto:      "tcp",
			port:       22,
			wantStatus: model.StatusDenied,
			wantPath:   []string{"R1", "FW1"},
		},
		{
			name:       "explicit allow HTTPS on FW1",
			src:        "10.0.1.10",
			dst:        "10.0.3.20",
			proto:      "tcp",
			port:       443,
			wantStatus: model.StatusAllowed,
			wantPath:   []string{"R1", "FW1"},
		},
		{
			name:       "implicit deny HTTP on FW1",
			src:        "10.0.1.10",
			dst:        "10.0.3.20",
			proto:      "tcp",
			port:       80,
			wantStatus: model.StatusDenied,
			wantPath:   []string{"R1", "FW1"},
		},
		{
			name:       "multi-hop allowed R1 -> FW1 -> R2",
			src:        "10.0.1.10",
			dst:        "10.0.4.50",
			proto:      "tcp",
			port:       8080,
			wantStatus: model.StatusAllowed,
			wantPath:   []string{"R1", "FW1", "R2"},
		},
		{
			name:       "routing loop R2 <-> R3",
			src:        "10.0.1.10",
			dst:        "10.0.99.5",
			proto:      "icmp",
			port:       0,
			wantStatus: model.StatusUnreachable,
			wantPath:   []string{"R1", "FW1", "R2", "R3", "R2"},
		},
		{
			name:       "no route to destination",
			src:        "10.0.1.10",
			dst:        "192.168.1.1",
			proto:      "tcp",
			port:       443,
			wantStatus: model.StatusUnreachable,
			wantPath:   []string{"R1"},
		},
		{
			name:       "unknown source subnet",
			src:        "172.16.0.5",
			dst:        "10.0.3.20",
			proto:      "tcp",
			port:       443,
			wantStatus: model.StatusUnreachable,
			wantPath:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkt := model.Packet{
				SrcIP:   netip.MustParseAddr(tc.src),
				DstIP:   netip.MustParseAddr(tc.dst),
				Proto:   tc.proto,
				DstPort: tc.port,
			}
			res := engine.Trace(netModel, pkt)
			if res.Status != tc.wantStatus {
				t.Errorf("got status %s (reason: %s), want %s", res.Status, res.Reason, tc.wantStatus)
			}
			if !reflect.DeepEqual(res.Path, tc.wantPath) {
				t.Errorf("got path %v, want %v", res.Path, tc.wantPath)
			}
		})
	}
}
