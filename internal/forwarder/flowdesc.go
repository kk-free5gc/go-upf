package forwarder

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IPFilterRule <- action s dir s proto s 'from' s src 'to' s dst
// action <- 'permit' / 'deny'
// dir <- 'in' / 'out'
// proto <- 'ip' / digit
// src <- addr s ports?
// dst <- addr s ports?
// addr <- 'any' / 'assigned' / cidr
// cidr <- ipv4addr ('/' digit)?
// ipv4addr <- digit ('.' digit){3}
// ports <- port (',' port)*
// port <- (digit '-' digit) / digit
// digit <- [1-9][0-9]+
// s <- ' '+

type FlowDesc struct {
	Action   string
	Dir      string
	Proto    uint8
	Src      *net.IPNet
	Dst      *net.IPNet
	SrcPorts [][]uint16
	DstPorts [][]uint16
}

// WNC: Modified signature to accept ueIPv4 and ueIPv6 for "any"/"assigned" fallback.
// These parameters are passed to ParseFlowDescIPNet to determine the correct wildcard
// type based on session type (IPv4 vs IPv6).
func ParseFlowDesc(s string, ueIPv4 net.IP, ueIPv6 net.IP) (*FlowDesc, error) {
	fd := new(FlowDesc)
	token := strings.Fields(s)
	pos := 0

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	switch token[pos] {
	case "permit":
		fd.Action = token[pos]
	default:
		return nil, fmt.Errorf("unknown action %v", token[pos])
	}
	pos++

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	switch token[pos] {
	case "in", "out":
		fd.Dir = token[pos]
	default:
		return nil, fmt.Errorf("unknown direction %v", token[pos])
	}
	pos++

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	switch token[pos] {
	case "ip":
		fd.Proto = 0xff
	default:
		v, err := strconv.ParseUint(token[pos], 10, 8)
		if err != nil {
			return nil, err
		}
		fd.Proto = uint8(v)
	}
	pos++

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	if token[pos] != "from" {
		return nil, fmt.Errorf("not match 'from'")
	}
	pos++

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	// WNC: Pass UE IP context to ParseFlowDescIPNet for "any"/"assigned" handling
	src, err := ParseFlowDescIPNet(token[pos], ueIPv4, ueIPv6)
	if err != nil {
		return nil, err
	}
	pos++
	fd.Src = src

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	sports, err := ParseFlowDescPorts(token[pos])
	if err == nil {
		fd.SrcPorts = sports
		pos++
	}

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	if token[pos] != "to" {
		return nil, fmt.Errorf("not match 'to'")
	}
	pos++

	if pos >= len(token) {
		return nil, fmt.Errorf("too few fields %v", len(token))
	}
	// WNC: Pass UE IP context to ParseFlowDescIPNet for "any"/"assigned" handling
	dst, err := ParseFlowDescIPNet(token[pos], ueIPv4, ueIPv6)
	if err != nil {
		return nil, err
	}
	pos++
	fd.Dst = dst

	if pos < len(token) {
		dports, err := ParseFlowDescPorts(token[pos])
		if err == nil {
			fd.DstPorts = dports
		}
	}

	return fd, nil
}

// WNC: ParseFlowDescIPNet is used when building the SDF filter section inside the PDI (and therefore the PDR).
// Modified to accept ueIPv4 and ueIPv6 to determine the correct wildcard type for "any"/"assigned".
// The gtp5g kernel module requires at least SRC_IPV4 or SRC_IPV6 to be present in the flow description
// (validated at gtp5g/src/genl/genl_pdr.c:807-814). We must return the correct wildcard based on
// session type to satisfy kernel validation.
//
// IMPORTANT: For dual-stack sessions, this function returns IPv4 wildcard. The caller (newFlowDesc)
// is responsible for detecting dual-stack and creating BOTH IPv4 and IPv6 attributes.
func ParseFlowDescIPNet(s string, ueIPv4 net.IP, ueIPv6 net.IP) (*net.IPNet, error) {
	if s == "any" || s == "assigned" {
		/* WNC:
		"any" means "match any peer", "assigned" means "match whichever UE IP the PDR already bound."

		Previously we returned nil, which caused the kernel to reject PDRs with -EINVAL because
		no SRC/DST IP attributes were sent. The kernel requires explicit IP addresses.

		Solution: Return appropriate wildcard based on session type:
		- IPv4-only session: return 0.0.0.0/0 (match any IPv4)
		- IPv6-only session: return ::/0 (match any IPv6)
		- Dual-stack session: return 0.0.0.0/0 (IPv4 wildcard)
		  The caller will detect dual-stack and add IPv6 wildcard separately

		This satisfies kernel validation while maintaining "match any" semantics.
		The actual UE anchoring lives in the PDI/FAR; the flow description wildcard
		just passes kernel validation without restricting packet matching.

		Reference: issue_gtp5g_sdf_filter_solution_251125.md
		*/

		// WNC: Determine session type from UE IP addresses
		hasIPv6Only := (ueIPv6 != nil && len(ueIPv6) > 0) && (ueIPv4 == nil || len(ueIPv4) == 0)

		if hasIPv6Only {
			// IPv6-only session - return ::/0 wildcard
			return &net.IPNet{
				IP:   net.IPv6zero,         // ::
				Mask: net.CIDRMask(0, 128), // /0 - match any IPv6
			}, nil
		} else {
			// IPv4-only or dual-stack - return 0.0.0.0/0 wildcard
			// For dual-stack, the caller will add IPv6 wildcard separately
			return &net.IPNet{
				IP:   net.IPv4zero,        // 0.0.0.0
				Mask: net.CIDRMask(0, 32), // /0 - match any IPv4
			}, nil
		}
	}

	// WNC: Parse explicit CIDR notation (e.g., "10.0.0.0/8")
	_, ipnet, err := net.ParseCIDR(s)
	if err == nil {
		return ipnet, nil
	}

	// WNC: Parse single IP address (e.g., "10.0.0.1")
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid address %v", s)
	}
	v4 := ip.To4()
	if v4 != nil {
		ip = v4
	}
	n := len(ip) * 8
	return &net.IPNet{
		IP:   ip,
		Mask: net.CIDRMask(n, n),
	}, nil
}

func ParseFlowDescPorts(s string) ([][]uint16, error) {
	var vals [][]uint16
	for _, port := range strings.Split(s, ",") {
		digit := strings.SplitN(port, "-", 2)
		switch len(digit) {
		case 1:
			v, err := strconv.ParseUint(digit[0], 10, 16)
			if err != nil {
				return nil, err
			}
			vals = append(vals, []uint16{uint16(v)})
		case 2:
			start, err := strconv.ParseUint(digit[0], 10, 16)
			if err != nil {
				return nil, err
			}
			end, err := strconv.ParseUint(digit[1], 10, 16)
			if err != nil {
				return nil, err
			}
			vals = append(vals, []uint16{uint16(start), uint16(end)})
		default:
			return nil, fmt.Errorf("invalid port: %q", port)
		}
	}
	return vals, nil
}
