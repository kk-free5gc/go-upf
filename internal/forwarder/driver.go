package forwarder

import (
	"fmt"
	"net"
	"sync"

	"github.com/pkg/errors"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/pkg/factory"
)

type Driver interface {
	Close()

	CreatePDR(uint64, *ie.IE) error
	UpdatePDR(uint64, *ie.IE) error
	RemovePDR(uint64, *ie.IE) error

	CreateFAR(uint64, *ie.IE) error
	UpdateFAR(uint64, *ie.IE) error
	RemoveFAR(uint64, *ie.IE) error

	CreateQER(uint64, *ie.IE) error
	UpdateQER(uint64, *ie.IE) error
	RemoveQER(uint64, *ie.IE) error

	CreateURR(uint64, *ie.IE) error
	UpdateURR(uint64, *ie.IE) ([]report.USAReport, error)
	RemoveURR(uint64, *ie.IE) ([]report.USAReport, error)
	QueryURR(uint64, uint32) ([]report.USAReport, error)

	CreateBAR(uint64, *ie.IE) error
	UpdateBAR(uint64, *ie.IE) error
	RemoveBAR(uint64, *ie.IE) error

	HandleReport(report.Handler)
}

func NewDriver(wg *sync.WaitGroup, cfg *factory.Config) (Driver, error) {
	cfgGtpu := cfg.Gtpu
	if cfgGtpu == nil {
		return nil, errors.Errorf("no Gtpu config")
	}

	logger.MainLog.Infof("starting Gtpu Forwarder [%s]", cfgGtpu.Forwarder)
	if cfgGtpu.Forwarder == "gtp5g" {
		var gtpuAddr string
		var mtu uint32
		for _, ifInfo := range cfgGtpu.IfList {
			mtu = ifInfo.MTU
			gtpuAddr = fmt.Sprintf("%s:%d", ifInfo.Addr, factory.UpfGtpDefaultPort)
			logger.MainLog.Infof("GTP Address: %q", gtpuAddr)
			break
		}
		if gtpuAddr == "" {
			return nil, errors.Errorf("not found GTP address")
		}
		driver, err := OpenGtp5g(wg, gtpuAddr, mtu)
		if err != nil {
			return nil, errors.Wrap(err, "open Gtp5g")
		}

		link := driver.Link()
		for _, dnn := range cfg.DnnList {
			hasIPv4 := dnn.Cidr != ""
			hasIPv6 := dnn.IPv6 != nil && dnn.IPv6.Prefix != ""

			// WNC: Process IPv4 pool (if configured)
			if hasIPv4 {
				_, dst, err := net.ParseCIDR(dnn.Cidr)
				if err != nil {
					logger.MainLog.Errorf("WNC: Failed to parse IPv4 CIDR for DNN %s: %v", dnn.Dnn, err)
					continue
				}
				err = link.RouteAdd(dst)
				if err != nil {
					driver.Close()
					return nil, errors.Wrapf(err, "WNC: Failed to add IPv4 route for DNN %s (CIDR: %s). "+
						"This is a FATAL error - UPF will stop due to duplicate or conflicting routes. "+
						"Please check upfcfg.yaml for duplicate DNN entries with the same CIDR, "+
						"or remove other preconfigured existing routes with: sudo ip route del %s dev upfgtp",
						dnn.Dnn, dnn.Cidr, dnn.Cidr)
				}
				snssaiStr := ""
				if dnn.Snssai != nil {
					if dnn.Snssai.Sd != "" {
						snssaiStr = fmt.Sprintf(" (S-NSSAI: SST:%d SD:%s)", dnn.Snssai.Sst, dnn.Snssai.Sd)
					} else {
						snssaiStr = fmt.Sprintf(" (S-NSSAI: SST:%d)", dnn.Snssai.Sst)
					}
				}
				logger.MainLog.Infof("WNC: Added IPv4 route for DNN %s%s: %s", dnn.Dnn, snssaiStr, dnn.Cidr)
			}

			// WNC: Process IPv6 pool (if configured)
			if hasIPv6 {
				_, dst6, err := net.ParseCIDR(dnn.IPv6.Prefix)
				if err != nil {
					logger.MainLog.Errorf("WNC: Failed to parse IPv6 prefix for DNN %s: %v", dnn.Dnn, err)
					continue
				}
				err = link.RouteAdd(dst6)
				if err != nil {
					driver.Close()
					return nil, errors.Wrapf(err, "WNC: Failed to add IPv6 route for DNN %s (Prefix: %s). "+
						"This is a FATAL error - UPF will stop due to duplicate or conflicting routes. "+
						"Please check upfcfg.yaml for duplicate DNN entries with the same IPv6 prefix, "+
						"or remove other preconfigured existing routes with: sudo ip -6 route del %s dev upfgtp",
						dnn.Dnn, dnn.IPv6.Prefix, dnn.IPv6.Prefix)
				}
				snssaiStr := ""
				if dnn.Snssai != nil {
					if dnn.Snssai.Sd != "" {
						snssaiStr = fmt.Sprintf(" (S-NSSAI: SST:%d SD:%s)", dnn.Snssai.Sst, dnn.Snssai.Sd)
					} else {
						snssaiStr = fmt.Sprintf(" (S-NSSAI: SST:%d)", dnn.Snssai.Sst)
					}
				}
				logger.MainLog.Infof("WNC: Added IPv6 route for DNN %s%s: %s (UE prefix length: /%d)",
					dnn.Dnn, snssaiStr, dnn.IPv6.Prefix, dnn.IPv6.UePrefixLength)

				// WNC: Assign gateway IPv6 address to upfgtp interface
				// Use the first address in the pool as the gateway
				gatewayIP := calculateGatewayIPv6(dst6)
				if gatewayIP != nil {
					// Use the pool prefix length for the gateway address on the interface
					ones, _ := dst6.Mask.Size()
					err = link.AddIPv6Address(gatewayIP, ones)
					if err != nil {
						logger.MainLog.Warnf("WNC: Failed to assign IPv6 gateway address for DNN %s: %v", dnn.Dnn, err)
						// Don't fail completely - routing still works
					} else {
						logger.MainLog.Infof("WNC: Assigned IPv6 gateway %s/%d to upfgtp for DNN %s",
							gatewayIP, ones, dnn.Dnn)
					}
				}
			}

			// WNC: Log dual-stack configuration
			if hasIPv4 && hasIPv6 {
				logger.MainLog.Infof("WNC: DNN %s configured for dual-stack (IPv4 + IPv6)", dnn.Dnn)
			}
		}
		return driver, nil
	}
	return nil, errors.Errorf("not support forwarder:%q", cfgGtpu.Forwarder)
}

// WNC: calculateGatewayIPv6 calculates the gateway IPv6 address for a pool
// Returns the first usable address in the IPv6 network (network address + 1)
func calculateGatewayIPv6(ipNet *net.IPNet) net.IP {
	if ipNet == nil || ipNet.IP == nil {
		return nil
	}

	// Ensure it's IPv6
	if ipNet.IP.To4() != nil {
		return nil
	}

	// Get the network address
	networkIP := ipNet.IP.Mask(ipNet.Mask)

	// Create a copy and increment by 1 to get the first usable address
	gatewayIP := make(net.IP, len(networkIP))
	copy(gatewayIP, networkIP)

	// Increment the IP address by 1 (start from the last byte)
	for i := len(gatewayIP) - 1; i >= 0; i-- {
		gatewayIP[i]++
		if gatewayIP[i] != 0 {
			break // No carry needed
		}
	}

	return gatewayIP
}
