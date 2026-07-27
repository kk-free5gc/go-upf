package forwarder

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/hashicorp/go-version"
	"github.com/khirono/go-genl"
	"github.com/khirono/go-nl"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-gtp5gnl"
	"github.com/free5gc/go-upf/internal/forwarder/buffnetlink"
	"github.com/free5gc/go-upf/internal/forwarder/perio"
	"github.com/free5gc/go-upf/internal/gtpv1"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/pkg/factory"
	logger_util "github.com/free5gc/util/logger"
)

const (
	expectedMinGtp5gVersion string = "0.9.5"
	expectedMaxGtp5gVersion string = "0.10.0"
	// WNC: Event ID for Router Solicitation monitoring (3GPP TS 29.244 Section 8.2.133)
	// Defined locally to avoid cross-package dependency on SMF internal context
	eventIDRouterSolicitation uint32 = 26
)

// WNC: Native byte order for netlink TLV serialization
var native binary.ByteOrder = gtp5gnl.NativeEndian()

type Gtp5g struct {
	mux           *nl.Mux
	link          *Gtp5gLink
	conn          *nl.Conn
	psConn        *nl.Conn
	client        *gtp5gnl.Client
	psClient      *gtp5gnl.Client
	bsnl          *buffnetlink.Server
	ps            *perio.Server
	log           *logrus.Entry
	version       string // WNC: Store gtp5g version for IPv6 feature detection
	ipv6Supported bool   // WNC: Runtime IPv6 support flag from kernel module
}

func OpenGtp5g(wg *sync.WaitGroup, addr string, mtu uint32) (*Gtp5g, error) {
	g := &Gtp5g{
		log: logger.FwderLog.WithField(logger_util.FieldCategory, "Gtp5g"),
	}

	mux, err := nl.NewMux()
	if err != nil {
		return nil, errors.Wrap(err, "new Mux")
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err = mux.Serve()
		if err != nil {
			g.log.Warnf("mux Serve err: %+v", err)
		}
	}()
	g.mux = mux

	link, err := OpenGtp5gLink(mux, addr, mtu, g.log)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "open link")
	}
	g.link = link

	conn, err := nl.Open(syscall.NETLINK_GENERIC)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "open netlink")
	}
	g.conn = conn

	c, err := gtp5gnl.NewClient(conn, mux)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "new client")
	}
	g.client = c

	psConn, err := nl.Open(syscall.NETLINK_GENERIC)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "open ps netlink")
	}
	g.psConn = psConn

	psc, err := gtp5gnl.NewClient(psConn, mux)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "new ps client")
	}
	g.psClient = psc

	err = g.checkVersion()
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "version mismatch")
	}

	bsnl, err := buffnetlink.OpenServer(wg, c.Client, mux)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "open buff(netlink) server")
	}
	g.bsnl = bsnl

	ps, err := perio.OpenServer(wg)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "open perio server")
	}
	g.ps = ps

	g.log.Infof("Forwarder started")
	return g, nil
}

func (g *Gtp5g) Close() {
	if g.conn != nil {
		g.conn.Close()
	}
	if g.psConn != nil {
		g.psConn.Close()
	}
	if g.link != nil {
		g.link.Close()
	}
	if g.mux != nil {
		g.mux.Close()
	}
	if g.bsnl != nil {
		g.bsnl.Close()
	}
	if g.ps != nil {
		g.ps.Close()
	}
}

func (g *Gtp5g) checkVersion() error {
	// get gtp5g version
	gtp5gVer, err := gtp5gnl.GetVersion(g.client)
	if err != nil {
		return err
	}

	// WNC: Store version for legacy checks
	g.version = gtp5gVer

	// WNC: Query actual feature support from kernel module
	features, err := gtp5gnl.GetFeatures(g.client)
	if err != nil {
		// Fallback to version-based detection for older kernels without GET_FEATURES
		g.log.Warnf("WNC: Unable to query kernel features (may be older module): %v", err)
		g.log.Infof("WNC: Falling back to version-based IPv6 detection")
		// Set based on version check as fallback
		minIPv6Ver, _ := version.NewVersion("0.9.0")
		nowVer, _ := version.NewVersion(gtp5gVer)
		g.ipv6Supported = (nowVer != nil && minIPv6Ver != nil && nowVer.GreaterThanOrEqual(minIPv6Ver))
	} else {
		// Use runtime feature flag from kernel module (respects ipv6_data_path param)
		g.ipv6Supported = features.IPv6DataPath
		g.log.Infof("WNC: Kernel reports IPv6 data path support: %v", g.ipv6Supported)
	}

	// compare version
	expMinVer, err := version.NewVersion(expectedMinGtp5gVersion)
	if err != nil {
		return errors.Wrapf(err, "parse expectedMinGtp5gVersion err")
	}
	expMaxVer, err := version.NewVersion(expectedMaxGtp5gVersion)
	if err != nil {
		return errors.Wrapf(err, "parse expectedMaxGtp5gVersion err")
	}
	nowVer, err := version.NewVersion(gtp5gVer)
	if err != nil {
		return errors.Wrapf(err, "Unable to parse gtp5g version(%s)", gtp5gVer)
	}
	if nowVer.LessThan(expMinVer) || nowVer.GreaterThanOrEqual(expMaxVer) {
		return errors.Errorf(
			"gtp5g version(%v) should be %s <= version < %s , please update it",
			nowVer, expectedMinGtp5gVersion, expectedMaxGtp5gVersion)
	}

	// WNC: Log IPv6 support capability
	if g.SupportsIPv6() {
		g.log.Infof("WNC: gtp5g version %s supports IPv6", gtp5gVer)
	} else {
		g.log.Warnf("WNC: gtp5g version %s does not support IPv6 (requires >= 0.9.0)", gtp5gVer)
	}

	return nil
}

// WNC: SupportsIPv6 checks if the gtp5g kernel module supports IPv6
// This now uses the runtime feature flag from GTP5G_CMD_GET_FEATURES
// which properly respects the ipv6_data_path module parameter
func (g *Gtp5g) SupportsIPv6() bool {
	return g.ipv6Supported
}

func (g *Gtp5g) Link() *Gtp5gLink {
	return g.link
}

// WNC: Modified signature to accept ueIPv4 and ueIPv6 for "any"/"assigned" fallback.
// These parameters are passed to ParseFlowDesc which will use them to determine
// the correct wildcard type (IPv4 0.0.0.0/0 vs IPv6 ::/0) based on session type.
func (g *Gtp5g) newFlowDesc(s string, swapSrcDst bool, ueIPv4 net.IP, ueIPv6 net.IP) (nl.AttrList, error) {
	var attrs nl.AttrList
	// WNC: Pass UE IP context to ParseFlowDesc for "any"/"assigned" handling
	fd, err := ParseFlowDesc(s, ueIPv4, ueIPv6)
	if err != nil {
		return nil, err
	}
	if swapSrcDst {
		fd.Src, fd.Dst = fd.Dst, fd.Src
		fd.SrcPorts, fd.DstPorts = fd.DstPorts, fd.SrcPorts
	}

	// WNC: Track whether the flow description explicitly contains IPv4 or IPv6 addresses
	// This is critical to prevent adding IPv4 attributes to IPv6-only flow descriptions
	// We check the ORIGINAL parsed addresses from the PFCP flow string, not runtime state
	var srcIPv4Set, dstIPv4Set bool
	var srcIPv6Set, dstIPv6Set bool
	var srcIsWildcard, dstIsWildcard bool

	// Check source address from flow description
	if fd.Src != nil && fd.Src.IP != nil {
		// Detect if this is a wildcard (0.0.0.0/0 or ::/0)
		srcIsWildcard = fd.Src.IP.IsUnspecified() || fd.Src.IP.Equal(net.IPv4zero) || fd.Src.IP.Equal(net.IPv6zero)

		if !srcIsWildcard {
			// Non-wildcard: track whether it's IPv4 or IPv6
			if fd.Src.IP.To4() != nil && len(fd.Src.IP) == net.IPv4len {
				srcIPv4Set = true
			} else if len(fd.Src.IP) == net.IPv6len {
				srcIPv6Set = true
			}
		} else {
			// Wildcard: determine IPv4 vs IPv6 based on IP length
			// net.IPv4zero has length 4, net.IPv6zero has length 16
			if len(fd.Src.IP) == net.IPv4len || fd.Src.IP.Equal(net.IPv4zero) {
				srcIPv4Set = true
			} else if len(fd.Src.IP) == net.IPv6len || fd.Src.IP.Equal(net.IPv6zero) {
				srcIPv6Set = true
			}
		}
	}

	// Check destination address from flow description
	if fd.Dst != nil && fd.Dst.IP != nil {
		// Detect if this is a wildcard (0.0.0.0/0 or ::/0)
		dstIsWildcard = fd.Dst.IP.IsUnspecified() || fd.Dst.IP.Equal(net.IPv4zero) || fd.Dst.IP.Equal(net.IPv6zero)

		if !dstIsWildcard {
			// Non-wildcard: track whether it's IPv4 or IPv6
			if fd.Dst.IP.To4() != nil && len(fd.Dst.IP) == net.IPv4len {
				dstIPv4Set = true
			} else if len(fd.Dst.IP) == net.IPv6len {
				dstIPv6Set = true
			}
		} else {
			// Wildcard: determine IPv4 vs IPv6 based on IP length
			if len(fd.Dst.IP) == net.IPv4len || fd.Dst.IP.Equal(net.IPv4zero) {
				dstIPv4Set = true
			} else if len(fd.Dst.IP) == net.IPv6len || fd.Dst.IP.Equal(net.IPv6zero) {
				dstIPv6Set = true
			}
		}
	}

	// WNC: Detect if this is a wildcard flow description (contains "any" or "assigned")
	isWildcardFlow := srcIsWildcard || dstIsWildcard

	// WNC: Detect if the flow description uses IPv4 wildcard (0.0.0.0/0)
	// Only these should trigger dual-stack selector emission, NOT IPv6-only flows
	hasIPv4Wildcard := (srcIPv4Set && srcIsWildcard) || (dstIPv4Set && dstIsWildcard)

	// WNC: Detect dual-stack scenario: UE has both IPs AND flow uses IPv4 wildcard
	// Only emit dual selectors for IPv4 wildcard catch-all PDRs, not for IPv6-specific rules
	hasBothIPs := (ueIPv4 != nil && len(ueIPv4) > 0) && (ueIPv6 != nil && len(ueIPv6) > 0) && hasIPv4Wildcard
	hasIPv6 := (ueIPv6 != nil && len(ueIPv6) > 0)

	// WNC: Detect if the flow description itself contains IPv6 addresses (from explicit PCF rules)
	fdHasIPv6 := srcIPv6Set || dstIPv6Set

	// WNC: Log flow descriptor analysis for debugging
	g.log.Infof("WNC: Flow descriptor analysis - srcIPv4Set=%v, dstIPv4Set=%v, srcIPv6Set=%v, dstIPv6Set=%v, isWildcard=%v, hasIPv4Wildcard=%v, hasBothIPs=%v",
		srcIPv4Set, dstIPv4Set, srcIPv6Set, dstIPv6Set, isWildcardFlow, hasIPv4Wildcard, hasBothIPs)

	// WNC: Check IPv6 support if needed
	if (hasIPv6 || fdHasIPv6) && !g.SupportsIPv6() {
		return nil, fmt.Errorf("WNC: IPv6 SDF filter but gtp5g version %s lacks IPv6 support", g.version)
	}

	switch fd.Action {
	case "permit":
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.FLOW_DESCRIPTION_ACTION,
			Value: nl.AttrU8(gtp5gnl.SDF_FILTER_PERMIT),
		})
	default:
		return nil, fmt.Errorf("not support action %v", fd.Action)
	}
	switch fd.Dir {
	case "in":
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.FLOW_DESCRIPTION_DIRECTION,
			Value: nl.AttrU8(gtp5gnl.SDF_FILTER_IN),
		})
	case "out":
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.FLOW_DESCRIPTION_DIRECTION,
			Value: nl.AttrU8(gtp5gnl.SDF_FILTER_OUT),
		})
	default:
		return nil, fmt.Errorf("not support dir %v", fd.Dir)
	}
	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.FLOW_DESCRIPTION_PROTOCOL,
		Value: nl.AttrU8(fd.Proto),
	})

	// WNC: Add source address - use tracked flags instead of runtime IP checks
	// This prevents IPv4 attributes from being added to IPv6-only flow descriptions
	if fd.Src != nil {
		if srcIPv6Set {
			// IPv6 source address (from explicit PCF rule or IPv6-only session)
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_IPV6,
				Value: nl.AttrBytes(fd.Src.IP.To16()),
			})
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_IPV6_MASK,
				Value: nl.AttrBytes(fd.Src.Mask),
			})
			g.log.Infof("WNC: Flow descriptor with IPv6 source: %v (srcIPv6Set=true)", fd.Src)
		} else if srcIPv4Set {
			// IPv4 source address
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_IPV4,
				Value: nl.AttrBytes(fd.Src.IP.To4()),
			})
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_MASK,
				Value: nl.AttrBytes(fd.Src.Mask),
			})
			g.log.Infof("WNC: Flow descriptor with IPv4 source: %v (srcIPv4Set=true)", fd.Src)

			// WNC: For dual-stack IPv4 WILDCARD flows only, ALSO emit IPv6 wildcard
			// This allows both IPv4 and IPv6 packets to match the catch-all PDR
			// hasBothIPs is only true when hasIPv4Wildcard is true, so this is safe
			g.log.Infof("WNC: Flow descriptor IPv4 attrs emitted=%v (hasBothIPs=%v, hasIPv4Wildcard=%v)",
				true, hasBothIPs, hasIPv4Wildcard)
			if hasBothIPs {
				ipv6Wildcard := net.IPv6zero
				ipv6Mask := net.CIDRMask(0, 128)
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_IPV6,
					Value: nl.AttrBytes(ipv6Wildcard.To16()),
				})
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_IPV6_MASK,
					Value: nl.AttrBytes(ipv6Mask),
				})
				g.log.Infof("WNC: Dual-stack IPv4 wildcard - also added IPv6 source wildcard: ::/0")
			}
		}
	}

	// WNC: Add destination address - use tracked flags instead of runtime IP checks
	// This prevents IPv4 attributes from being added to IPv6-only flow descriptions
	if fd.Dst != nil {
		if dstIPv6Set {
			// IPv6 destination address (from explicit PCF rule or IPv6-only session)
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_IPV6,
				Value: nl.AttrBytes(fd.Dst.IP.To16()),
			})
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_IPV6_MASK,
				Value: nl.AttrBytes(fd.Dst.Mask),
			})
			g.log.Infof("WNC: Flow descriptor with IPv6 destination: %v (dstIPv6Set=true)", fd.Dst)
		} else if dstIPv4Set {
			// IPv4 destination address
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_IPV4,
				Value: nl.AttrBytes(fd.Dst.IP.To4()),
			})
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_MASK,
				Value: nl.AttrBytes(fd.Dst.Mask),
			})
			g.log.Infof("WNC: Flow descriptor with IPv4 destination: %v (dstIPv4Set=true)", fd.Dst)

			// WNC: For dual-stack IPv4 WILDCARD flows only, ALSO emit IPv6 wildcard
			// This allows both IPv4 and IPv6 packets to match the catch-all PDR
			// hasBothIPs is only true when hasIPv4Wildcard is true, so this is safe
			if hasBothIPs {
				ipv6Wildcard := net.IPv6zero
				ipv6Mask := net.CIDRMask(0, 128)
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_IPV6,
					Value: nl.AttrBytes(ipv6Wildcard.To16()),
				})
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_IPV6_MASK,
					Value: nl.AttrBytes(ipv6Mask),
				})
				g.log.Infof("WNC: Dual-stack IPv4 wildcard - also added IPv6 destination wildcard: ::/0")
			}
		}
	}

	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.FLOW_DESCRIPTION_SRC_PORT,
		Value: nl.AttrBytes(convertSlice(fd.SrcPorts)),
	})
	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.FLOW_DESCRIPTION_DEST_PORT,
		Value: nl.AttrBytes(convertSlice(fd.DstPorts)),
	})
	return attrs, nil
}

func convertSlice(ports [][]uint16) []byte {
	b := make([]byte, len(ports)*4)
	off := 0
	for _, p := range ports {
		x := (*uint32)(unsafe.Pointer(&b[off]))
		switch len(p) {
		case 1:
			*x = uint32(p[0])<<16 | uint32(p[0])
		case 2:
			*x = uint32(p[0])<<16 | uint32(p[1])
		}
		off += 4
	}
	return b
}

// WNC: Modified signature to accept ueIPv4 and ueIPv6 for flow description fallback.
// When flow description contains "any" or "assigned", we need to know the session type
// (IPv4 vs IPv6) to emit the correct wildcard (0.0.0.0/0 vs ::/0) that satisfies
// kernel validation at gtp5g/src/genl/genl_pdr.c:807-814.
func (g *Gtp5g) newSdfFilter(i *ie.IE, srcIf uint8, ueIPv4 net.IP, ueIPv6 net.IP) (nl.AttrList, error) {
	var attrs nl.AttrList

	v, err := i.SDFFilter()
	if err != nil {
		return nil, err
	}

	if v.HasFD() {
		swapSrcDst := (srcIf == ie.SrcInterfaceAccess)
		// WNC: Pass UE IP context to newFlowDesc for "any"/"assigned" handling
		fd, err := g.newFlowDesc(v.FlowDescription, swapSrcDst, ueIPv4, ueIPv6)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.SDF_FILTER_FLOW_DESCRIPTION,
			Value: fd,
		})
	}
	if v.HasTTC() {
		// TODO:
		// v.ToSTrafficClass string
		x := uint16(29)
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.SDF_FILTER_TOS_TRAFFIC_CLASS,
			Value: nl.AttrU16(x),
		})
	}
	if v.HasSPI() {
		// TODO:
		// v.SecurityParameterIndex string
		x := uint32(30)
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.SDF_FILTER_SECURITY_PARAMETER_INDEX,
			Value: nl.AttrU32(x),
		})
	}
	if v.HasFL() {
		// TODO:
		// v.FlowLabel string
		x := uint32(31)
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.SDF_FILTER_FLOW_LABEL,
			Value: nl.AttrU32(x),
		})
	}
	if v.HasBID() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.SDF_FILTER_SDF_FILTER_ID,
			Value: nl.AttrU32(v.SDFFilterID),
		})
	}

	return attrs, nil
}

func (g *Gtp5g) newPdi(i *ie.IE) (nl.AttrList, error) {
	var attrs nl.AttrList

	ies, err := i.PDI()
	if err != nil {
		return nil, err
	}

	var srcIf uint8
	var sdfIEs []*ie.IE
	// WNC: Capture UE IP addresses for flow description fallback logic
	var ueIPv4 net.IP
	var ueIPv6 net.IP

	for _, x := range ies {
		switch x.Type {
		case ie.SourceInterface:
			v, err := x.SourceInterface()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDI_SRC_INTF,
				Value: nl.AttrU8(v),
			})
			srcIf = v
		case ie.FTEID:
			v, err := x.FTEID()
			if err != nil {
				break
			}

			// Start F-TEID attribute list
			fteidAttrs := nl.AttrList{
				{
					Type:  gtp5gnl.F_TEID_I_TEID,
					Value: nl.AttrU32(v.TEID),
				},
			}

			// WNC: Handle IPv4 GTP-U endpoint
			if len(v.IPv4Address) > 0 {
				fteidAttrs = append(fteidAttrs, nl.Attr{
					Type:  gtp5gnl.F_TEID_GTPU_ADDR_IPV4,
					Value: nl.AttrBytes(v.IPv4Address),
				})
			}

			// WNC: Handle IPv6 GTP-U endpoint (NEW)
			if len(v.IPv6Address) > 0 {
				if g.SupportsIPv6() {
					fteidAttrs = append(fteidAttrs, nl.Attr{
						Type:  gtp5gnl.F_TEID_GTPU_ADDR_IPV6,
						Value: nl.AttrBytes(v.IPv6Address),
					})
					g.log.Infof("WNC: F-TEID GTP-U IPv6 endpoint: %v", net.IP(v.IPv6Address))
				} else {
					g.log.Warnf("WNC: F-TEID IPv6 address present but gtp5g version %s does not support IPv6", g.version)
				}
			}

			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDI_F_TEID,
				Value: fteidAttrs,
			})
		case ie.NetworkInstance:
		case ie.UEIPAddress:
			v, err := x.UEIPAddress()
			if err != nil {
				break
			}

			// WNC: Handle IPv4 UE address
			if len(v.IPv4Address) > 0 {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.PDI_UE_ADDR_IPV4,
					Value: nl.AttrBytes(v.IPv4Address),
				})
				// WNC: Capture for flow description fallback
				ueIPv4 = net.IP(v.IPv4Address)
			}

			// WNC: Handle IPv6 UE address (NEW)
			if len(v.IPv6Address) > 0 {
				if g.SupportsIPv6() {
					attrs = append(attrs, nl.Attr{
						Type:  gtp5gnl.PDI_UE_ADDR_IPV6,
						Value: nl.AttrBytes(v.IPv6Address),
					})
					// WNC: emit the UE IPv6 prefix length so gtp5g matches the UE's
					// /64 rather than its exact /128 (SLAAC downlink fix). Fall back
					// to 64 when the PFCP IE does not carry a prefix length.
					ueIPv6PrefixLen := v.IPv6PrefixDelegationBits
					if ueIPv6PrefixLen == 0 {
						ueIPv6PrefixLen = 64
					}
					attrs = append(attrs, nl.Attr{
						Type:  gtp5gnl.PDI_UE_ADDR_IPV6_PREFIX_LEN,
						Value: nl.AttrU8(ueIPv6PrefixLen),
					})
					g.log.Infof("WNC: PDI UE IPv6 address: %v /%d", net.IP(v.IPv6Address), ueIPv6PrefixLen)
					// WNC: Capture for flow description fallback
					ueIPv6 = net.IP(v.IPv6Address)
				} else {
					g.log.Warnf("WNC: IPv6 UE address present but gtp5g version %s does not support IPv6", g.version)
				}
			}
		case ie.SDFFilter:
			sdfIEs = append(sdfIEs, x)
		case ie.ApplicationID:
			// WNC: Handle ApplicationID for RS monitoring
			appID, err := x.ApplicationID()
			if err != nil {
				break
			}
			if len(appID) > 0 {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.PDI_APP_ID,
					Value: nl.AttrString(string(appID)),
				})
				g.log.Infof("WNC: PDI ApplicationID set to: %s", string(appID))
			}
		}
	}

	// WNC: Process SDF filters with UE IP context for "any"/"assigned" fallback
	for _, x := range sdfIEs {
		v, err := g.newSdfFilter(x, srcIf, ueIPv4, ueIPv6)
		if err == nil {
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDI_SDF_FILTER,
				Value: v,
			})
		}
	}

	return attrs, nil
}

// WNC: dumpPDRNetlinkRequest builds and dumps the complete netlink request (including headers)
// that would be sent to the kernel for CreatePDR/UpdatePDR. This shows the exact TLV layout
// (nlmsg_len, command, offsets, hex dump) needed to correlate with kernel gtp5g_dev_config_pdr logs.
func dumpPDRNetlinkRequest(client *gtp5gnl.Client, link *gtp5gnl.Link, oid gtp5gnl.OID, attrs []nl.Attr, isUpdate bool, prefix string) string {
	var dump string

	// WNC: Build the netlink request exactly as CreatePDROID/UpdatePDROID does
	var flags int
	var cmdName string
	if isUpdate {
		flags = syscall.NLM_F_REPLACE | syscall.NLM_F_ACK
		cmdName = "CMD_ADD_PDR (UPDATE)"
	} else {
		flags = syscall.NLM_F_EXCL | syscall.NLM_F_ACK
		cmdName = "CMD_ADD_PDR (CREATE)"
	}

	req := nl.NewRequest(client.ID, flags)
	err := req.Append(genl.Header{Cmd: gtp5gnl.CMD_ADD_PDR})
	if err != nil {
		return fmt.Sprintf("%s ERROR building genl header: %v\n", prefix, err)
	}

	pdrid, ok := oid.ID()
	if !ok {
		return fmt.Sprintf("%s ERROR: invalid OID: %v\n", prefix, oid)
	}

	// WNC: Append LINK and PDR_ID attributes
	err = req.Append(&nl.AttrList{
		{
			Type:  gtp5gnl.LINK,
			Value: nl.AttrU32(link.Index),
		},
		{
			Type:  gtp5gnl.PDR_ID,
			Value: nl.AttrU16(pdrid),
		},
	})
	if err != nil {
		return fmt.Sprintf("%s ERROR appending LINK/PDR_ID: %v\n", prefix, err)
	}

	// WNC: Append SEID if present
	seid, ok := oid.SEID()
	if ok {
		err = req.Append(&nl.Attr{
			Type:  gtp5gnl.PDR_SEID,
			Value: nl.AttrU64(seid),
		})
		if err != nil {
			return fmt.Sprintf("%s ERROR appending SEID: %v\n", prefix, err)
		}
	}

	// WNC: Append the PDR attributes
	err = req.Append(nl.AttrList(attrs))
	if err != nil {
		return fmt.Sprintf("%s ERROR appending PDR attrs: %v\n", prefix, err)
	}

	// WNC: Serialize the complete request to show what the kernel receives
	var totalLen int
	for _, iov := range req.Iovs {
		totalLen += int(iov.Len)
	}

	buf := make([]byte, totalLen)
	offset := 0
	for _, iov := range req.Iovs {
		iovBytes := (*[1 << 30]byte)(unsafe.Pointer(iov.Base))[:iov.Len:iov.Len]
		copy(buf[offset:], iovBytes)
		offset += int(iov.Len)
	}

	// WNC: Dump the complete netlink message with headers
	dump += fmt.Sprintf("%s Netlink Request Dump for %s:\n", prefix, cmdName)
	dump += fmt.Sprintf("%s   Total buffer length: %d bytes\n", prefix, len(buf))
	dump += fmt.Sprintf("%s   Header.Len (nlmsg_len): %d\n", prefix, req.Header.Len)
	dump += fmt.Sprintf("%s   SEID: 0x%x, PDR_ID: %d\n", prefix, seid, pdrid)
	dump += fmt.Sprintf("%s   Raw hex dump:\n%s", prefix, hex.Dump(buf))

	// WNC: Parse and log netlink attributes (skip netlink header 16 bytes + genl header 4 bytes)
	if len(buf) > 20 {
		dump += fmt.Sprintf("%s   Parsed attributes (offset 20+):\n", prefix)
		dump += parseNetlinkAttrs(buf[20:], prefix, 0)
	}

	return dump
}

// WNC: parseNetlinkAttrs recursively parses and logs netlink attributes showing the actual
// TLV structure with NLA_F_NESTED flags, lengths, and types as the kernel sees them.
func parseNetlinkAttrs(buf []byte, prefix string, depth int) string {
	var dump string
	indent := ""
	for i := 0; i < depth; i++ {
		indent += "  "
	}

	offset := 0
	attrIndex := 0
	for offset < len(buf) {
		if len(buf[offset:]) < 4 {
			dump += fmt.Sprintf("%s%s  [remaining %d bytes - too short for attr header]\n",
				prefix, indent, len(buf[offset:]))
			break
		}

		// WNC: Parse attribute header (4 bytes: 2 bytes len, 2 bytes type)
		attrLen := native.Uint16(buf[offset : offset+2])
		attrType := native.Uint16(buf[offset+2 : offset+4])

		if attrLen < 4 || int(attrLen) > len(buf[offset:]) {
			dump += fmt.Sprintf("%s%s  [attr %d] INVALID: len=%d type=%d (remaining=%d)\n",
				prefix, indent, attrIndex, attrLen, attrType, len(buf[offset:]))
			break
		}

		// WNC: Show type with NLA_F_NESTED flag if present
		typeStr := fmt.Sprintf("%d", attrType)
		if attrType&0x8000 != 0 {
			typeStr = fmt.Sprintf("%d|NLA_F_NESTED (actual=%d)", attrType, attrType&0x7FFF)
		}

		dump += fmt.Sprintf("%s%s  [attr %d] type=%s len=%d offset=%d\n",
			prefix, indent, attrIndex, typeStr, attrLen, offset)

		// WNC: For nested attributes, recurse
		if attrType&0x8000 != 0 && attrLen > 4 {
			dump += parseNetlinkAttrs(buf[offset+4:offset+int(attrLen)], prefix, depth+1)
		} else if attrLen > 4 {
			// WNC: Show value for simple attributes
			valueLen := int(attrLen) - 4
			if valueLen <= 16 {
				value := buf[offset+4 : offset+int(attrLen)]
				dump += fmt.Sprintf("%s%s    value: %v (hex: %x)\n",
					prefix, indent, value, value)
			}
		}

		// WNC: Move to next attribute (with 4-byte alignment)
		alignedLen := (int(attrLen) + 3) & ^3
		offset += alignedLen
		attrIndex++
	}

	return dump
}

func (g *Gtp5g) CreatePDR(lSeid uint64, req *ie.IE) error {
	var pdrid uint64
	var attrs []nl.Attr
	// WNC: Variables for detailed logging
	var precedence uint32
	var farID, qerID, urrID uint32
	var srcIntf uint8
	var fteidTEID uint32
	var fteidIPv4, fteidIPv6, ueIPv4, ueIPv6 net.IP
	var flowDescs []string

	ies, err := req.CreatePDR()
	if err != nil {
		return err
	}

	for _, i := range ies {
		switch i.Type {
		case ie.PDRID:
			v, err := i.PDRID()
			if err != nil {
				break
			}
			pdrid = uint64(v)
		case ie.Precedence:
			v, err := i.Precedence()
			if err != nil {
				break
			}
			precedence = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_PRECEDENCE,
				Value: nl.AttrU32(v),
			})
		case ie.PDI:
			v, err := g.newPdi(i)
			if err != nil {
				break
			}
			if v != nil {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.PDR_PDI,
					Value: v,
				})
			}
			// WNC: Extract PDI details for logging
			pdiIEs, _ := i.PDI()
			for _, pdiIE := range pdiIEs {
				switch pdiIE.Type {
				case ie.SourceInterface:
					if si, err := pdiIE.SourceInterface(); err == nil {
						srcIntf = si
					}
				case ie.FTEID:
					if fteid, err := pdiIE.FTEID(); err == nil {
						fteidTEID = fteid.TEID
						if len(fteid.IPv4Address) > 0 {
							fteidIPv4 = net.IP(fteid.IPv4Address)
						}
						if len(fteid.IPv6Address) > 0 {
							fteidIPv6 = net.IP(fteid.IPv6Address)
						}
					}
				case ie.UEIPAddress:
					if ueIP, err := pdiIE.UEIPAddress(); err == nil {
						if len(ueIP.IPv4Address) > 0 {
							ueIPv4 = net.IP(ueIP.IPv4Address)
						}
						if len(ueIP.IPv6Address) > 0 {
							ueIPv6 = net.IP(ueIP.IPv6Address)
						}
					}
				case ie.SDFFilter:
					if sdf, err := pdiIE.SDFFilter(); err == nil {
						if sdf.FlowDescription != "" {
							flowDescs = append(flowDescs, sdf.FlowDescription)
						}
					}
				}
			}
		case ie.OuterHeaderRemoval:
			v, err := i.OuterHeaderRemovalDescription()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_OUTER_HEADER_REMOVAL,
				Value: nl.AttrU8(v),
			})
			// ignore GTPUExternsionHeaderDeletion
		case ie.FARID:
			v, err := i.FARID()
			if err != nil {
				break
			}
			farID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_FAR_ID,
				Value: nl.AttrU32(v),
			})
		case ie.QERID:
			v, err := i.QERID()
			if err != nil {
				break
			}
			qerID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_QER_ID,
				Value: nl.AttrU32(v),
			})
		case ie.URRID:
			v, err := i.URRID()
			if err != nil {
				break
			}
			urrID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_URR_ID,
				Value: nl.AttrU32(v),
			})
		}
	}

	// TODO:
	// Not in 3GPP spec, just used for routing
	// var roleAddrIpv4 net.IP
	// roleAddrIpv4 = net.IPv4(34, 35, 36, 37)
	// pdr.RoleAddrIpv4 = &roleAddrIpv4

	// TODO:
	// Not in 3GPP spec, just used for buffering
	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.PDR_UNIX_SOCKET_PATH,
		Value: nl.AttrString(gtp5gnl.PdrAddrForNetlink),
	})

	oid := gtp5gnl.OID{lSeid, pdrid}

	// WNC: Log PDR creation request details before kernel call
	logger.WncTracef("WNC: CreatePDR request - SEID: 0x%x, PDR_ID: %d, Precedence: %d, SrcIntf: %d, FAR_ID: %d, QER_ID: %d, URR_ID: %d",
		lSeid, pdrid, precedence, srcIntf, farID, qerID, urrID)
	if fteidIPv4 != nil || fteidIPv6 != nil {
		logger.WncTracef("WNC: CreatePDR F-TEID - TEID: 0x%x, IPv4: %v, IPv6: %v", fteidTEID, fteidIPv4, fteidIPv6)
	}
	if ueIPv4 != nil || ueIPv6 != nil {
		logger.WncTracef("WNC: CreatePDR UE IP - IPv4: %v, IPv6: %v", ueIPv4, ueIPv6)
	}
	if len(flowDescs) > 0 {
		logger.WncTracef("WNC: CreatePDR Flow Descriptions: %v", flowDescs)
	}

	err = gtp5gnl.CreatePDROID(g.client, g.link.link, oid, attrs)
	if err != nil {
		// WNC: Log detailed error information
		g.log.Errorf("WNC: CreatePDR FAILED - SEID: 0x%x, PDR_ID: %d, Error: %v", lSeid, pdrid, err)
		logger.WncTracef("WNC: CreatePDR failure context - Precedence: %d, SrcIntf: %d, FAR_ID: %d, F-TEID: 0x%x/%v/%v, UE_IP: %v/%v",
			precedence, srcIntf, farID, fteidTEID, fteidIPv4, fteidIPv6, ueIPv4, ueIPv6)
		// WNC: Dump complete netlink request (with headers) for kernel correlation
		logger.WncTracef("%s", dumpPDRNetlinkRequest(g.client, g.link.link, oid, attrs, false, "WNC:"))
	}
	return err
}

func (g *Gtp5g) UpdatePDR(lSeid uint64, req *ie.IE) error {
	var pdrid uint64
	var attrs []nl.Attr
	// WNC: Variables for detailed logging
	var precedence uint32
	var farID, qerID, urrID uint32
	var srcIntf uint8
	var fteidTEID uint32
	var fteidIPv4, fteidIPv6, ueIPv4, ueIPv6 net.IP
	var flowDescs []string

	ies, err := req.UpdatePDR()
	if err != nil {
		return err
	}

	for _, i := range ies {
		switch i.Type {
		case ie.PDRID:
			v, err := i.PDRID()
			if err != nil {
				break
			}
			pdrid = uint64(v)
		case ie.Precedence:
			v, err := i.Precedence()
			if err != nil {
				break
			}
			precedence = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_PRECEDENCE,
				Value: nl.AttrU32(v),
			})
		case ie.PDI:
			v, err := g.newPdi(i)
			if err != nil {
				break
			}
			if v != nil {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.PDR_PDI,
					Value: v,
				})
			}
			// WNC: Extract PDI details for logging
			pdiIEs, _ := i.PDI()
			for _, pdiIE := range pdiIEs {
				switch pdiIE.Type {
				case ie.SourceInterface:
					if si, err := pdiIE.SourceInterface(); err == nil {
						srcIntf = si
					}
				case ie.FTEID:
					if fteid, err := pdiIE.FTEID(); err == nil {
						fteidTEID = fteid.TEID
						if len(fteid.IPv4Address) > 0 {
							fteidIPv4 = net.IP(fteid.IPv4Address)
						}
						if len(fteid.IPv6Address) > 0 {
							fteidIPv6 = net.IP(fteid.IPv6Address)
						}
					}
				case ie.UEIPAddress:
					if ueIP, err := pdiIE.UEIPAddress(); err == nil {
						if len(ueIP.IPv4Address) > 0 {
							ueIPv4 = net.IP(ueIP.IPv4Address)
						}
						if len(ueIP.IPv6Address) > 0 {
							ueIPv6 = net.IP(ueIP.IPv6Address)
						}
					}
				case ie.SDFFilter:
					if sdf, err := pdiIE.SDFFilter(); err == nil {
						if sdf.FlowDescription != "" {
							flowDescs = append(flowDescs, sdf.FlowDescription)
						}
					}
				}
			}
		case ie.OuterHeaderRemoval:
			v, err := i.OuterHeaderRemovalDescription()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_OUTER_HEADER_REMOVAL,
				Value: nl.AttrU8(v),
			})
			// ignore GTPUExternsionHeaderDeletion
		case ie.FARID:
			v, err := i.FARID()
			if err != nil {
				break
			}
			farID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_FAR_ID,
				Value: nl.AttrU32(v),
			})
		case ie.QERID:
			v, err := i.QERID()
			if err != nil {
				break
			}
			qerID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_QER_ID,
				Value: nl.AttrU32(v),
			})
		case ie.URRID:
			v, err := i.URRID()
			if err != nil {
				break
			}
			urrID = v // WNC: Capture for logging
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.PDR_URR_ID,
				Value: nl.AttrU32(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, pdrid}

	// WNC: Log PDR update request details before kernel call
	logger.WncTracef("WNC: UpdatePDR request - SEID: 0x%x, PDR_ID: %d, Precedence: %d, SrcIntf: %d, FAR_ID: %d, QER_ID: %d, URR_ID: %d",
		lSeid, pdrid, precedence, srcIntf, farID, qerID, urrID)
	if fteidIPv4 != nil || fteidIPv6 != nil {
		logger.WncTracef("WNC: UpdatePDR F-TEID - TEID: 0x%x, IPv4: %v, IPv6: %v", fteidTEID, fteidIPv4, fteidIPv6)
	}
	if ueIPv4 != nil || ueIPv6 != nil {
		logger.WncTracef("WNC: UpdatePDR UE IP - IPv4: %v, IPv6: %v", ueIPv4, ueIPv6)
	}
	if len(flowDescs) > 0 {
		logger.WncTracef("WNC: UpdatePDR Flow Descriptions: %v", flowDescs)
	}

	err = gtp5gnl.UpdatePDROID(g.client, g.link.link, oid, attrs)
	if err != nil {
		// WNC: Log detailed error information
		g.log.Errorf("WNC: UpdatePDR FAILED - SEID: 0x%x, PDR_ID: %d, Error: %v", lSeid, pdrid, err)
		logger.WncTracef("WNC: UpdatePDR failure context - Precedence: %d, SrcIntf: %d, FAR_ID: %d, F-TEID: 0x%x/%v/%v, UE_IP: %v/%v",
			precedence, srcIntf, farID, fteidTEID, fteidIPv4, fteidIPv6, ueIPv4, ueIPv6)
		// WNC: Dump complete netlink request (with headers) for kernel correlation
		logger.WncTracef("%s", dumpPDRNetlinkRequest(g.client, g.link.link, oid, attrs, true, "WNC:"))
	}
	return err
}

func (g *Gtp5g) RemovePDR(lSeid uint64, req *ie.IE) error {
	v, err := req.PDRID()
	if err != nil {
		return errors.New("not found PDRID")
	}
	oid := gtp5gnl.OID{lSeid, uint64(v)}
	return gtp5gnl.RemovePDROID(g.client, g.link.link, oid)
}

func (g *Gtp5g) newForwardingParameter(ies []*ie.IE) (nl.AttrList, error) {
	var attrs nl.AttrList

	for _, x := range ies {
		switch x.Type {
		case ie.DestinationInterface:
		case ie.NetworkInstance:
		case ie.OuterHeaderCreation:
			v, err := x.OuterHeaderCreation()
			if err != nil {
				break
			}
			var hc nl.AttrList
			hc = append(hc, nl.Attr{
				Type:  gtp5gnl.OUTER_HEADER_CREATION_DESCRIPTION,
				Value: nl.AttrU16(v.OuterHeaderCreationDescription),
			})
			if x.HasTEID() {
				hc = append(hc, nl.Attr{
					Type:  gtp5gnl.OUTER_HEADER_CREATION_O_TEID,
					Value: nl.AttrU32(v.TEID),
				})
				// GTPv1-U port
				hc = append(hc, nl.Attr{
					Type:  gtp5gnl.OUTER_HEADER_CREATION_PORT,
					Value: nl.AttrU16(factory.UpfGtpDefaultPort),
				})
			} else {
				hc = append(hc, nl.Attr{
					Type:  gtp5gnl.OUTER_HEADER_CREATION_PORT,
					Value: nl.AttrU16(v.PortNumber),
				})
			}
			if x.HasIPv4() {
				hc = append(hc, nl.Attr{
					Type:  gtp5gnl.OUTER_HEADER_CREATION_PEER_ADDR_IPV4,
					Value: nl.AttrBytes(v.IPv4Address),
				})
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FORWARDING_PARAMETER_OUTER_HEADER_CREATION,
				Value: hc,
			})
		case ie.ForwardingPolicy:
			v, err := x.ForwardingPolicyIdentifier()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FORWARDING_PARAMETER_FORWARDING_POLICY,
				Value: nl.AttrString(v),
			})
		case ie.PFCPSMReqFlags:
			v, err := x.PFCPSMReqFlags()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FORWARDING_PARAMETER_PFCPSM_REQ_FLAGS,
				Value: nl.AttrU8(v),
			})
		}
	}

	return attrs, nil
}

func (g *Gtp5g) CreateFAR(lSeid uint64, req *ie.IE) error {
	var farid uint64
	var attrs []nl.Attr

	ies, err := req.CreateFAR()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.FARID:
			v, err := i.FARID()
			if err != nil {
				return err
			}
			farid = uint64(v)
		case ie.ApplyAction:
			b, err := i.ApplyAction()
			if err != nil {
				return err
			}
			var act report.ApplyAction
			err = act.Unmarshal(b)
			if err != nil {
				return err
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FAR_APPLY_ACTION,
				Value: nl.AttrU16(act.Flags),
			})
		case ie.ForwardingParameters:
			xs, err := i.ForwardingParameters()
			if err != nil {
				return err
			}
			v, err := g.newForwardingParameter(xs)
			if err != nil {
				break
			}
			if v != nil {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FAR_FORWARDING_PARAMETER,
					Value: v,
				})
			}
		case ie.BARID:
			v, err := i.BARID()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FAR_BAR_ID,
				Value: nl.AttrU8(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, farid}
	return gtp5gnl.CreateFAROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) UpdateFAR(lSeid uint64, req *ie.IE) error {
	var farid uint64
	var attrs []nl.Attr

	ies, err := req.UpdateFAR()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.FARID:
			v, err := i.FARID()
			if err != nil {
				return err
			}
			farid = uint64(v)
		case ie.ApplyAction:
			b, err := i.ApplyAction()
			if err != nil {
				return err
			}
			var act report.ApplyAction
			err = act.Unmarshal(b)
			if err != nil {
				return err
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FAR_APPLY_ACTION,
				Value: nl.AttrU16(act.Flags),
			})
			g.applyAction(lSeid, int(farid), act)
		case ie.UpdateForwardingParameters:
			xs, err := i.UpdateForwardingParameters()
			if err != nil {
				return err
			}
			v, err := g.newForwardingParameter(xs)
			if err != nil {
				break
			}
			if v != nil {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.FAR_FORWARDING_PARAMETER,
					Value: v,
				})
			}
		case ie.BARID:
			v, err := i.BARID()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.FAR_BAR_ID,
				Value: nl.AttrU8(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, farid}
	return gtp5gnl.UpdateFAROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) RemoveFAR(lSeid uint64, req *ie.IE) error {
	v, err := req.FARID()
	if err != nil {
		return errors.New("not found FARID")
	}
	oid := gtp5gnl.OID{lSeid, uint64(v)}
	return gtp5gnl.RemoveFAROID(g.client, g.link.link, oid)
}

func (g *Gtp5g) CreateQER(lSeid uint64, req *ie.IE) error {
	var qerid uint64
	var attrs []nl.Attr

	ies, err := req.CreateQER()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.QERID:
			// M
			v, err := i.QERID()
			if err != nil {
				break
			}
			qerid = uint64(v)
		case ie.QERCorrelationID:
			// C
			v, err := i.QERCorrelationID()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_CORR_ID,
				Value: nl.AttrU32(v),
			})
		case ie.GateStatus:
			// M
			v, err := i.GateStatus()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_GATE,
				Value: nl.AttrU8(v),
			})
		case ie.MBR:
			// C
			ul, err := i.MBRUL()
			if err != nil {
				break
			}
			dl, err := i.MBRDL()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type: gtp5gnl.QER_MBR,
				Value: nl.AttrList{
					{
						Type:  gtp5gnl.QER_MBR_UL_HIGH32,
						Value: nl.AttrU32(ul >> 8),
					},
					{
						Type:  gtp5gnl.QER_MBR_UL_LOW8,
						Value: nl.AttrU8(ul),
					},
					{
						Type:  gtp5gnl.QER_MBR_DL_HIGH32,
						Value: nl.AttrU32(dl >> 8),
					},
					{
						Type:  gtp5gnl.QER_MBR_DL_LOW8,
						Value: nl.AttrU8(dl),
					},
				},
			})
		case ie.GBR:
			// C
			ul, err := i.GBRUL()
			if err != nil {
				break
			}
			dl, err := i.GBRDL()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type: gtp5gnl.QER_GBR,
				Value: nl.AttrList{
					{
						Type:  gtp5gnl.QER_GBR_UL_HIGH32,
						Value: nl.AttrU32(ul >> 8),
					},
					{
						Type:  gtp5gnl.QER_GBR_UL_LOW8,
						Value: nl.AttrU8(ul),
					},
					{
						Type:  gtp5gnl.QER_GBR_DL_HIGH32,
						Value: nl.AttrU32(dl >> 8),
					},
					{
						Type:  gtp5gnl.QER_GBR_DL_LOW8,
						Value: nl.AttrU8(dl),
					},
				},
			})
		case ie.QFI:
			// C
			v, err := i.QFI()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_QFI,
				Value: nl.AttrU8(v),
			})
		case ie.RQI:
			// C
			v, err := i.RQI()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_RQI,
				Value: nl.AttrU8(v),
			})
		case ie.PagingPolicyIndicator:
			// C
			v, err := i.PagingPolicyIndicator()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_PPI,
				Value: nl.AttrU8(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, qerid}
	return gtp5gnl.CreateQEROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) UpdateQER(lSeid uint64, req *ie.IE) error {
	var qerid uint64
	var attrs []nl.Attr

	ies, err := req.UpdateQER()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.QERID:
			// M
			v, err := i.QERID()
			if err != nil {
				break
			}
			qerid = uint64(v)
		case ie.QERCorrelationID:
			// C
			v, err := i.QERCorrelationID()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_CORR_ID,
				Value: nl.AttrU32(v),
			})
		case ie.GateStatus:
			// M
			v, err := i.GateStatus()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_GATE,
				Value: nl.AttrU8(v),
			})
		case ie.MBR:
			// C
			ul, err := i.MBRUL()
			if err != nil {
				break
			}
			dl, err := i.MBRDL()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type: gtp5gnl.QER_MBR,
				Value: nl.AttrList{
					{
						Type:  gtp5gnl.QER_MBR_UL_HIGH32,
						Value: nl.AttrU32(ul >> 8),
					},
					{
						Type:  gtp5gnl.QER_MBR_UL_LOW8,
						Value: nl.AttrU8(ul),
					},
					{
						Type:  gtp5gnl.QER_MBR_DL_HIGH32,
						Value: nl.AttrU32(dl >> 8),
					},
					{
						Type:  gtp5gnl.QER_MBR_DL_LOW8,
						Value: nl.AttrU8(dl),
					},
				},
			})
		case ie.GBR:
			// C
			ul, err := i.GBRUL()
			if err != nil {
				break
			}
			dl, err := i.GBRDL()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type: gtp5gnl.QER_GBR,
				Value: nl.AttrList{
					{
						Type:  gtp5gnl.QER_GBR_UL_HIGH32,
						Value: nl.AttrU32(ul >> 8),
					},
					{
						Type:  gtp5gnl.QER_GBR_UL_LOW8,
						Value: nl.AttrU8(ul),
					},
					{
						Type:  gtp5gnl.QER_GBR_DL_HIGH32,
						Value: nl.AttrU32(dl >> 8),
					},
					{
						Type:  gtp5gnl.QER_GBR_DL_LOW8,
						Value: nl.AttrU8(dl),
					},
				},
			})
		case ie.QFI:
			// C
			v, err := i.QFI()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_QFI,
				Value: nl.AttrU8(v),
			})
		case ie.RQI:
			// C
			v, err := i.RQI()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_RQI,
				Value: nl.AttrU8(v),
			})
		case ie.PagingPolicyIndicator:
			// C
			v, err := i.PagingPolicyIndicator()
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.QER_PPI,
				Value: nl.AttrU8(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, qerid}
	return gtp5gnl.UpdateQEROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) RemoveQER(lSeid uint64, req *ie.IE) error {
	v, err := req.QERID()
	if err != nil {
		return errors.New("not found QERID")
	}
	oid := gtp5gnl.OID{lSeid, uint64(v)}
	return gtp5gnl.RemoveQEROID(g.client, g.link.link, oid)
}

func (g *Gtp5g) newVolumeThreshold(i *ie.IE) (nl.AttrList, error) {
	var attrs nl.AttrList

	v, err := i.VolumeThreshold()
	if err != nil {
		return nil, err
	}

	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.URR_VOLUME_THRESHOLD_FLAG,
		Value: nl.AttrU8(v.Flags),
	})
	if v.HasTOVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_THRESHOLD_TOVOL,
			Value: nl.AttrU64(v.TotalVolume),
		})
	}
	if v.HasULVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_THRESHOLD_UVOL,
			Value: nl.AttrU64(v.UplinkVolume),
		})
	}
	if v.HasDLVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_THRESHOLD_DVOL,
			Value: nl.AttrU64(v.DownlinkVolume),
		})
	}

	return attrs, nil
}

func (g *Gtp5g) newVolumeQuota(i *ie.IE) (nl.AttrList, error) {
	var attrs nl.AttrList

	v, err := i.VolumeQuota()
	if err != nil {
		return nil, err
	}

	attrs = append(attrs, nl.Attr{
		Type:  gtp5gnl.URR_VOLUME_QUOTA_FLAG,
		Value: nl.AttrU8(v.Flags),
	})
	if v.HasTOVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_QUOTA_TOVOL,
			Value: nl.AttrU64(v.TotalVolume),
		})
	}
	if v.HasULVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_QUOTA_UVOL,
			Value: nl.AttrU64(v.UplinkVolume),
		})
	}
	if v.HasDLVOL() {
		attrs = append(attrs, nl.Attr{
			Type:  gtp5gnl.URR_VOLUME_QUOTA_DVOL,
			Value: nl.AttrU64(v.DownlinkVolume),
		})
	}

	return attrs, nil
}

// buildUrrAttrs extracts URR attributes from PFCP IEs and builds netlink attribute list.
// This helper consolidates the attribute-building logic for both CreateURR and UpdateURR,
// ensuring consistent handling of EVETH-triggered RS monitoring metadata.
//
// Returns:
//   - attrs: netlink attribute list ready for kernel submission
//   - rptTrig: parsed reporting trigger flags
//   - urrid: URR ID extracted from IEs
//   - measurePeriod: measurement period (0 if not present)
//   - err: any parsing error encountered
func (g *Gtp5g) buildUrrAttrs(ies []*ie.IE) (attrs []nl.Attr, rptTrig report.ReportingTrigger, urrid uint32, measurePeriod time.Duration, err error) {
	var measureMethod uint8

	for _, i := range ies {
		switch i.Type {
		case ie.URRID:
			urrid, err = i.URRID()
			if err != nil {
				return
			}
		case ie.MeasurementMethod:
			measureMethod, err = i.MeasurementMethod()
			if err != nil {
				return
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_MEASUREMENT_METHOD,
				Value: nl.AttrU8(measureMethod),
			})
		case ie.ReportingTriggers:
			var v []byte
			v, err = i.ReportingTriggers()
			if err != nil {
				return
			}
			err = rptTrig.Unmarshal(v)
			if err != nil {
				return
			}
			// WNC: Log PFCP ReportingTriggers after unmarshaling from PFCP IE
			g.log.Infof("WNC: URR %d PFCP ReportingTriggers flags=0x%X Eveth=%v (from PFCP IE)",
				urrid, rptTrig.Flags, rptTrig.EVETH())

			// WNC: Marshal ReportingTriggers to proper PFCP IE format (TS 29.244)
			payload := rptTrig.MarshalReportingTriggersIE()
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_REPORTING_TRIGGER,
				Value: nl.AttrBytes(payload),
			})

			// WNC: Log the PFCP octets being sent to kernel via netlink CreateURR
			g.log.Infof("WNC: URR %d PFCP ReportingTriggers octets=%02x%02x (expect oct6 bit 0x10 for Eveth) Eveth=%v",
				urrid, payload[0], payload[1], rptTrig.EVETH())

			// WNC: If EVETH (Event Threshold) trigger is set, add RS monitoring event metadata
			if rptTrig.EVETH() {
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.URR_EVENT_ID,
					Value: nl.AttrU32(eventIDRouterSolicitation), // 26
				})
				attrs = append(attrs, nl.Attr{
					Type:  gtp5gnl.URR_EVENT_THRESHOLD,
					Value: nl.AttrU32(1), // trigger on first RS
				})
				g.log.Infof("WNC: URR %d tagged for RS monitoring (EventID=%d, threshold=%d)", urrid,
					eventIDRouterSolicitation, 1)
			}
		case ie.MeasurementPeriod:
			measurePeriod, err = i.MeasurementPeriod()
			if err != nil {
				return
			}
			if measurePeriod <= 0 {
				err = errors.New("invalid measurement period")
				return
			}
			// TODO: convert time.Duration -> ?
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_MEASUREMENT_PERIOD,
				Value: nl.AttrU32(measurePeriod),
			})
		case ie.MeasurementInformation:
			v, err := i.MeasurementInformation()
			if err != nil {
				return attrs, rptTrig, urrid, measurePeriod, err
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_MEASUREMENT_INFO,
				Value: nl.AttrU64(uint64(v)),
			})
		case ie.VolumeThreshold:
			var v nl.AttrList
			v, err = g.newVolumeThreshold(i)
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_VOLUME_THRESHOLD,
				Value: v,
			})
		case ie.VolumeQuota:
			var v nl.AttrList
			v, err = g.newVolumeQuota(i)
			if err != nil {
				break
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.URR_VOLUME_QUOTA,
				Value: v,
			})
			// WNC: EventInformation IE removed - we rely on ApplicationID tagging instead
		}
	}

	return attrs, rptTrig, urrid, measurePeriod, nil
}

func (g *Gtp5g) CreateURR(lSeid uint64, req *ie.IE) error {
	ies, err := req.CreateURR()
	if err != nil {
		return err
	}

	// WNC: Use helper to build URR attributes with EVETH RS monitoring support
	attrs, rptTrig, urrid, measurePeriod, err := g.buildUrrAttrs(ies)
	if err != nil {
		return err
	}

	if rptTrig.PERIO() {
		if measurePeriod <= 0 {
			return errors.New("invalid measurement period")
		}
		g.ps.AddPeriodReportTimer(lSeid, urrid, measurePeriod)
	}

	oid := gtp5gnl.OID{lSeid, uint64(urrid)}
	return gtp5gnl.CreateURROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) UpdateURR(lSeid uint64, req *ie.IE) ([]report.USAReport, error) {
	var usars []report.USAReport

	ies, err := req.UpdateURR()
	if err != nil {
		return nil, err
	}

	// WNC: Use helper to build URR attributes with EVETH RS monitoring support
	attrs, _, urrid32, _, err := g.buildUrrAttrs(ies)
	if err != nil {
		return nil, err
	}

	// TODO: should apply PERIO updateURR and receive final report from old URR

	oid := gtp5gnl.OID{lSeid, uint64(urrid32)}
	rs, err := gtp5gnl.UpdateURROID(g.client, g.link.link, oid, attrs)
	if err != nil {
		return nil, err
	}

	if rs == nil {
		return nil, nil
	}

	for _, r := range rs {
		usar := report.USAReport{
			URRID:       r.URRID,
			QueryUrrRef: r.QueryUrrRef,
			StartTime:   r.StartTime,
			EndTime:     r.EndTime,
		}

		usar.USARTrigger.Flags = r.USARTrigger
		usar.VolumMeasure = report.VolumeMeasure{
			TotalVolume:    r.VolMeasurement.TotalVolume,
			UplinkVolume:   r.VolMeasurement.UplinkVolume,
			DownlinkVolume: r.VolMeasurement.DownlinkVolume,
			TotalPktNum:    r.VolMeasurement.TotalPktNum,
			UplinkPktNum:   r.VolMeasurement.UplinkPktNum,
			DownlinkPktNum: r.VolMeasurement.DownlinkPktNum,
		}

		usars = append(usars, usar)
	}

	return usars, err
}

func (g *Gtp5g) RemoveURR(lSeid uint64, req *ie.IE) ([]report.USAReport, error) {
	var usars []report.USAReport

	v, err := req.URRID()
	if err != nil {
		return nil, errors.New("not found URRID")
	}

	g.ps.DelPeriodReportTimer(lSeid, v)

	oid := gtp5gnl.OID{lSeid, uint64(v)}
	rs, err := gtp5gnl.RemoveURROID(g.client, g.link.link, oid)
	if err != nil {
		return nil, err
	}

	if rs == nil {
		return nil, nil
	}

	for _, r := range rs {
		usar := report.USAReport{
			URRID:       r.URRID,
			QueryUrrRef: r.QueryUrrRef,
			StartTime:   r.StartTime,
			EndTime:     r.EndTime,
		}

		usar.USARTrigger.Flags = r.USARTrigger
		usar.VolumMeasure = report.VolumeMeasure{
			TotalVolume:    r.VolMeasurement.TotalVolume,
			UplinkVolume:   r.VolMeasurement.UplinkVolume,
			DownlinkVolume: r.VolMeasurement.DownlinkVolume,
			TotalPktNum:    r.VolMeasurement.TotalPktNum,
			UplinkPktNum:   r.VolMeasurement.UplinkPktNum,
			DownlinkPktNum: r.VolMeasurement.DownlinkPktNum,
		}

		usars = append(usars, usar)
	}

	return usars, err
}

func (g *Gtp5g) CreateBAR(lSeid uint64, req *ie.IE) error {
	var barid uint64
	var attrs []nl.Attr

	ies, err := req.CreateBAR()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.BARID:
			v, err := i.BARID()
			if err != nil {
				return err
			}
			barid = uint64(v)
		case ie.DownlinkDataNotificationDelay:
			v, err := i.DownlinkDataNotificationDelay()
			if err != nil {
				return err
			}
			// TODO: convert time.Duration -> ?
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.BAR_DOWNLINK_DATA_NOTIFICATION_DELAY,
				Value: nl.AttrU8(v),
			})
		case ie.SuggestedBufferingPacketsCount:
			v, err := i.SuggestedBufferingPacketsCount()
			if err != nil {
				return err
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.BAR_BUFFERING_PACKETS_COUNT,
				Value: nl.AttrU16(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, barid}
	return gtp5gnl.CreateBAROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) UpdateBAR(lSeid uint64, req *ie.IE) error {
	var barid uint64
	var attrs []nl.Attr

	ies, err := req.UpdateBAR()
	if err != nil {
		return err
	}
	for _, i := range ies {
		switch i.Type {
		case ie.BARID:
			v, err := i.BARID()
			if err != nil {
				return err
			}
			barid = uint64(v)
		case ie.DownlinkDataNotificationDelay:
			v, err := i.DownlinkDataNotificationDelay()
			if err != nil {
				return err
			}
			// TODO: convert time.Duration -> ?
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.BAR_DOWNLINK_DATA_NOTIFICATION_DELAY,
				Value: nl.AttrU8(v),
			})
		case ie.SuggestedBufferingPacketsCount:
			v, err := i.SuggestedBufferingPacketsCount()
			if err != nil {
				return err
			}
			attrs = append(attrs, nl.Attr{
				Type:  gtp5gnl.BAR_BUFFERING_PACKETS_COUNT,
				Value: nl.AttrU16(v),
			})
		}
	}

	oid := gtp5gnl.OID{lSeid, barid}
	return gtp5gnl.UpdateBAROID(g.client, g.link.link, oid, attrs)
}

func (g *Gtp5g) RemoveBAR(lSeid uint64, req *ie.IE) error {
	v, err := req.BARID()
	if err != nil {
		return errors.New("not found BARID")
	}
	oid := gtp5gnl.OID{lSeid, uint64(v)}
	return gtp5gnl.RemoveBAROID(g.client, g.link.link, oid)
}

func (g *Gtp5g) QueryURR(lSeid uint64, urrid uint32) ([]report.USAReport, error) {
	return g.queryURR(lSeid, urrid, false)
}

func (g *Gtp5g) psQueryURR(lSeidUrridsMap map[uint64][]uint32) (map[uint64][]report.USAReport, error) {
	return g.queryMultiURR(lSeidUrridsMap, true)
}

func (g *Gtp5g) queryURR(lSeid uint64, urrid uint32, ps bool) ([]report.USAReport, error) {
	var usars []report.USAReport

	oid := gtp5gnl.OID{lSeid, uint64(urrid)}
	c := g.client
	if ps {
		c = g.psClient
	}
	rs, err := gtp5gnl.GetReportOID(c, g.link.link, oid)
	if err != nil {
		return nil, errors.Wrapf(err, "queryURR[%#x:%#x]", lSeid, urrid)
	}

	if rs == nil {
		return nil, nil
	}

	for _, r := range rs {
		usar := report.USAReport{
			URRID:       r.URRID,
			QueryUrrRef: r.QueryUrrRef,
			StartTime:   r.StartTime,
			EndTime:     r.EndTime,
		}

		usar.VolumMeasure = report.VolumeMeasure{
			TotalVolume:    r.VolMeasurement.TotalVolume,
			UplinkVolume:   r.VolMeasurement.UplinkVolume,
			DownlinkVolume: r.VolMeasurement.DownlinkVolume,
			TotalPktNum:    r.VolMeasurement.TotalPktNum,
			UplinkPktNum:   r.VolMeasurement.UplinkPktNum,
			DownlinkPktNum: r.VolMeasurement.DownlinkPktNum,
		}

		usars = append(usars, usar)
	}

	g.log.Tracef("queryURR: %+v", usars)

	return usars, nil
}

func (g *Gtp5g) QueryMultiURR(lSeidUrridsMap map[uint64][]uint32) (map[uint64][]report.USAReport, error) {
	return g.queryMultiURR(lSeidUrridsMap, false)
}

func (g *Gtp5g) queryMultiURR(lSeidUrridsMap map[uint64][]uint32, ps bool) (map[uint64][]report.USAReport, error) {
	var oids []gtp5gnl.OID
	var reports []gtp5gnl.USAReport

	c := g.client
	if ps {
		c = g.psClient
	}

	// WNC: Build complete OID list - let GetMultiReportsOID handle chunking internally
	// WNC: The byte-aware chunker in getMultiReportsOIDChunk will determine optimal batch sizes
	// WNC: based on actual netlink payload budget, not a fixed 64-URR limit
	for seid, urrIds := range lSeidUrridsMap {
		for _, urrId := range urrIds {
			oids = append(oids, gtp5gnl.OID{seid, uint64(urrId)})
		}
	}

	if len(oids) > 0 {
		// WNC: Send all OIDs in one call - internal chunking handles message size limits
		g.log.Debugf("WNC: Requesting reports for %d URRs (byte-aware chunking enabled)", len(oids))
		rs, err := gtp5gnl.GetMultiReportsOID(c, g.link.link, oids)
		if err != nil {
			return nil, errors.Wrapf(err, "queryMultiURR[%+v]", lSeidUrridsMap)
		}

		g.log.Tracef("WNC: Reports received: %+v URRs", len(rs))
		reports = append(reports, rs...)
	}

	if reports == nil {
		return nil, nil
	}

	usars := make(map[uint64][]report.USAReport)
	for _, r := range reports {
		usar := report.USAReport{
			URRID:       r.URRID,
			QueryUrrRef: r.QueryUrrRef,
			StartTime:   r.StartTime,
			EndTime:     r.EndTime,
		}

		usar.VolumMeasure = report.VolumeMeasure{
			TotalVolume:    r.VolMeasurement.TotalVolume,
			UplinkVolume:   r.VolMeasurement.UplinkVolume,
			DownlinkVolume: r.VolMeasurement.DownlinkVolume,
			TotalPktNum:    r.VolMeasurement.TotalPktNum,
			UplinkPktNum:   r.VolMeasurement.UplinkPktNum,
			DownlinkPktNum: r.VolMeasurement.DownlinkPktNum,
		}
		usars[r.SEID] = append(usars[r.SEID], usar)
	}

	g.log.Tracef("queryMultiURR: %+v", usars)

	return usars, nil
}

func (g *Gtp5g) HandleReport(handler report.Handler) {
	g.bsnl.Handle(handler)
	g.ps.Handle(handler, g.psQueryURR)
}

func (g *Gtp5g) applyAction(lSeid uint64, farid int, action report.ApplyAction) {
	oid := gtp5gnl.OID{lSeid, uint64(farid)}
	far, err := gtp5gnl.GetFAROID(g.client, g.link.link, oid)
	if err != nil {
		g.log.Errorf("applyAction err: %+v", err)
		return
	}
	if far.Action&report.APPLY_ACT_BUFF == 0 {
		return
	}
	switch {
	case action.DROP():
		// BUFF -> DROP
		for _, pdrid := range far.PDRIDs {
			for {
				_, ok := g.bsnl.Pop(lSeid, pdrid)
				if !ok {
					break
				}
			}
		}
	case action.FORW():
		// BUFF -> FORW
		for _, pdrid := range far.PDRIDs {
			oid := gtp5gnl.OID{lSeid, uint64(pdrid)}
			pdr, err := gtp5gnl.GetPDROID(g.client, g.link.link, oid)
			if err != nil {
				g.log.Warnf("applyAction GetPDROID err: %+v", err)
				continue
			}
			var qer *gtp5gnl.QER
			for _, qerId := range pdr.QERID {
				oid := gtp5gnl.OID{lSeid, uint64(qerId)}
				q, err := gtp5gnl.GetQEROID(g.client, g.link.link, oid)
				if err != nil {
					g.log.Warnf("applyAction GetQEROID err: %+v", err)
					continue
				}
				if q.QFI != 0 {
					qer = q
					break
				}
			}
			for {
				pkt, ok := g.bsnl.Pop(lSeid, pdrid)
				if !ok {
					break
				}
				err := g.WritePacket(far, qer, pkt)
				if err != nil {
					g.log.Warnf("applyAction WritePacket err: %+v", err)
					continue
				}
			}
		}
	}
}

func (g *Gtp5g) WritePacket(far *gtp5gnl.FAR, qer *gtp5gnl.QER, pkt []byte) error {
	if far.Param == nil || far.Param.Creation == nil {
		return errors.New("far param not found")
	}
	hc := far.Param.Creation
	addr := &net.UDPAddr{
		IP:   hc.PeerAddr,
		Port: int(hc.Port),
	}
	msg := gtpv1.Message{
		Flags:   0x34,
		Type:    gtpv1.MsgTypeTPDU,
		TEID:    hc.TEID,
		Payload: pkt,
	}
	if qer != nil {
		msg.Exts = []gtpv1.Encoder{
			gtpv1.PDUSessionContainer{
				PDUType:   0,
				QoSFlowID: qer.QFI,
			},
		}
	}
	n := msg.Len()
	b := make([]byte, n)
	_, err := msg.Encode(b)
	if err != nil {
		return err
	}
	_, err = g.link.WriteTo(b, addr)
	return err
}

// WNC: InjectRA sends Router Advertisement packet to UE via gtp5g kernel module (Phase 3.2.4)
// This method is called by the HTTP handler when SMF requests RA injection
func (g *Gtp5g) InjectRA(seid uint64, pdrID uint16, raPacket []byte) error {
	// WNC: Check IPv6 capability before attempting RA injection
	if !g.SupportsIPv6() {
		return fmt.Errorf("WNC: RA injection not supported - gtp5g version %s lacks IPv6 support (requires >= 0.9.0)", g.version)
	}

	// Validate packet length before attempting injection
	if len(raPacket) < 48 {
		return fmt.Errorf("WNC: RA packet too short (%d bytes, minimum 48)", len(raPacket))
	}

	if g.client == nil {
		return fmt.Errorf("WNC: gtp5gnl client not initialized")
	}

	g.log.Infof("WNC: Injecting RA packet (SEID=%d, PDR_ID=%d, packet_len=%d)",
		seid, pdrID, len(raPacket))

	// Call go-gtp5gnl InjectRA which sends netlink message to gtp5g kernel module
	err := g.client.InjectRA(g.link.link.Index, seid, pdrID, raPacket)
	if err != nil {
		g.log.Errorf("WNC: Failed to inject RA (SEID=%d, PDR_ID=%d): %v", seid, pdrID, err)
		return fmt.Errorf("WNC: RA injection failed: %w", err)
	}

	g.log.Infof("WNC: RA packet injected successfully (SEID=%d, PDR_ID=%d)", seid, pdrID)
	return nil
}
