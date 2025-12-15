package forwarder

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseFlowDesc(t *testing.T) {
	cases := []struct {
		name   string
		s      string
		ueIPv4 net.IP
		ueIPv6 net.IP
		fd     FlowDesc
		err    error
	}{
		{
			name:   "host addr",
			s:      "permit out ip from 10.20.30.40 to 50.60.70.80",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				Src: &net.IPNet{
					IP:   net.IPv4(10, 20, 30, 40).To4(),
					Mask: net.CIDRMask(32, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4(50, 60, 70, 80).To4(),
					Mask: net.CIDRMask(32, 32),
				},
			},
		},
		{
			name:   "proto",
			s:      "permit out 210 from 10.20.30.40 to 50.60.70.80",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  210,
				Src: &net.IPNet{
					IP:   net.IPv4(10, 20, 30, 40).To4(),
					Mask: net.CIDRMask(32, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4(50, 60, 70, 80).To4(),
					Mask: net.CIDRMask(32, 32),
				},
			},
		},
		{
			name:   "network addr",
			s:      "permit out ip from 10.20.30.40/24 to 50.60.70.80/16",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				Src: &net.IPNet{
					IP:   net.IPv4(10, 20, 30, 0).To4(),
					Mask: net.CIDRMask(24, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4(50, 60, 0, 0).To4(),
					Mask: net.CIDRMask(16, 32),
				},
			},
		},
		{
			name:   "source port",
			s:      "permit out ip from 10.20.30.0/24 345,789-792,1023-1026 to 50.60.0.0/16",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				Src: &net.IPNet{
					IP:   net.IPv4(10, 20, 30, 0).To4(),
					Mask: net.CIDRMask(24, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4(50, 60, 0, 0).To4(),
					Mask: net.CIDRMask(16, 32),
				},
				SrcPorts: [][]uint16{
					{
						345,
					},
					{
						789,
						792,
					},
					{
						1023,
						1026,
					},
				},
			},
		},
		{
			name:   "dst port",
			s:      "permit out ip from 10.20.30.0/24 to 50.60.0.0/16 345,789-792,1023-1026",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				Src: &net.IPNet{
					IP:   net.IPv4(10, 20, 30, 0).To4(),
					Mask: net.CIDRMask(24, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4(50, 60, 0, 0).To4(),
					Mask: net.CIDRMask(16, 32),
				},
				DstPorts: [][]uint16{
					{
						345,
					},
					{
						789,
						792,
					},
					{
						1023,
						1026,
					},
				},
			},
		},
		{
			name:   "any to assigned - IPv4 only",
			s:      "permit out ip from any to assigned",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: nil,
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				// WNC: IPv4-only session - returns 0.0.0.0/0 wildcard
				Src: &net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, 32),
				},
			},
		},
		{
			name:   "any to assigned - IPv6 only",
			s:      "permit out ip from any to assigned",
			ueIPv4: nil,
			ueIPv6: net.ParseIP("2001:db8::1"),
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				// WNC: IPv6-only session - returns ::/0 wildcard
				Src: &net.IPNet{
					IP:   net.IPv6zero,
					Mask: net.CIDRMask(0, 128),
				},
				Dst: &net.IPNet{
					IP:   net.IPv6zero,
					Mask: net.CIDRMask(0, 128),
				},
			},
		},
		{
			name:   "any to assigned - dual-stack",
			s:      "permit out ip from any to assigned",
			ueIPv4: net.ParseIP("10.0.0.1"),
			ueIPv6: net.ParseIP("2001:db8::1"),
			fd: FlowDesc{
				Action: "permit",
				Dir:    "out",
				Proto:  0xff,
				// WNC: Dual-stack session - returns 0.0.0.0/0 wildcard (IPv4)
				// Caller is responsible for adding IPv6 wildcard separately
				Src: &net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, 32),
				},
				Dst: &net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, 32),
				},
			},
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			// WNC: Call ParseFlowDesc with UE IP context from test case
			fd, err := ParseFlowDesc(tt.s, tt.ueIPv4, tt.ueIPv6)
			if tt.err == nil {
				if err != nil {
					t.Fatal(err)
				}
				assert.Equal(t, &tt.fd, fd)
			} else if err != tt.err {
				t.Errorf("wantErr %v; but got %v", tt.err, err)
			}
		})
	}
}
