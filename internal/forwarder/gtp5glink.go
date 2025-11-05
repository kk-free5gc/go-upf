package forwarder

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"

	"github.com/khirono/go-nl"
	"github.com/khirono/go-rtnllink"
	"github.com/khirono/go-rtnlroute"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"

	"github.com/free5gc/go-gtp5gnl"
)

type Gtp5gLink struct {
	mux    *nl.Mux
	rtconn *nl.Conn
	client *nl.Client
	link   *gtp5gnl.Link
	conn   *net.UDPConn
	f      *os.File
	log    *logrus.Entry
}

func OpenGtp5gLink(mux *nl.Mux, addr string, mtu uint32, log *logrus.Entry) (*Gtp5gLink, error) {
	g := &Gtp5gLink{
		log: log,
	}

	g.mux = mux

	rtconn, err := nl.Open(syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, errors.Wrap(err, "open")
	}
	g.rtconn = rtconn
	g.client = nl.NewClient(rtconn, mux)

	laddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "resolve addr")
	}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "listen")
	}
	g.conn = conn

	// TODO: Duplicate fd
	f, err := conn.File()
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "file")
	}
	g.f = f

	linkinfo := &nl.Attr{
		Type: syscall.IFLA_LINKINFO,
		Value: nl.AttrList{
			{
				Type:  rtnllink.IFLA_INFO_KIND,
				Value: nl.AttrString("gtp5g"),
			},
			{
				Type: rtnllink.IFLA_INFO_DATA,
				Value: nl.AttrList{
					{
						Type:  gtp5gnl.IFLA_FD1,
						Value: nl.AttrU32(f.Fd()),
					},
					{
						Type:  gtp5gnl.IFLA_HASHSIZE,
						Value: nl.AttrU32(131072),
					},
				},
			},
		},
	}
	attrs := []*nl.Attr{linkinfo}

	if mtu != 0 {
		attrs = append(attrs, &nl.Attr{
			Type:  syscall.IFLA_MTU,
			Value: nl.AttrU32(mtu),
		})
	}

	err = rtnllink.Create(g.client, "upfgtp", attrs...)
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "create")
	}
	err = rtnllink.Up(g.client, "upfgtp")
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "up")
	}

	// WNC: Enable IPv6 forwarding on upfgtp interface
	err = enableIPv6Forwarding("upfgtp", log)
	if err != nil {
		log.Warnf("WNC: Failed to enable IPv6 forwarding on upfgtp: %v", err)
		// Don't fail completely - IPv4 still works
	}

	link, err := gtp5gnl.GetLink("upfgtp")
	if err != nil {
		g.Close()
		return nil, errors.Wrap(err, "get link")
	}
	g.link = link
	return g, nil
}

// WNC: enableIPv6Forwarding enables IPv6 packet forwarding on the specified interface
func enableIPv6Forwarding(ifName string, log *logrus.Entry) error {
	// Enable IPv6 forwarding for the specific interface
	// Path: /proc/sys/net/ipv6/conf/<interface>/forwarding
	sysctlPath := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/forwarding", ifName)

	err := os.WriteFile(sysctlPath, []byte("1"), 0644)
	if err != nil {
		return errors.Wrapf(err, "WNC: failed to write to %s", sysctlPath)
	}

	log.Infof("WNC: Enabled IPv6 forwarding on interface %s", ifName)
	return nil
}

func (g *Gtp5gLink) Close() {
	if g.f != nil {
		err := g.f.Close()
		if err != nil {
			g.log.Warnf("file close err: %+v", err)
		}
	}
	if g.conn != nil {
		err := g.conn.Close()
		if err != nil {
			g.log.Warnf("conn close err: %+v", err)
		}
	}
	if g.link != nil {
		err := rtnllink.Remove(g.client, "upfgtp")
		if err != nil {
			g.log.Warnf("rtnllink remove err: %+v", err)
		}
	}
	if g.rtconn != nil {
		g.rtconn.Close()
	}
}

func (g *Gtp5gLink) RouteAdd(dst *net.IPNet) error {
	r := &rtnlroute.Request{
		Header: rtnlroute.Header{
			Table:    syscall.RT_TABLE_MAIN,
			Scope:    syscall.RT_SCOPE_UNIVERSE,
			Protocol: syscall.RTPROT_STATIC,
			Type:     syscall.RTN_UNICAST,
		},
	}
	err := r.AddDst(dst)
	if err != nil {
		return err
	}
	err = r.AddIfName(g.link.Name)
	if err != nil {
		return err
	}
	return rtnlroute.Create(g.client, r)
}

// WNC: AddIPv6Address assigns an IPv6 address to the gtp5g interface
// This is typically used to assign the gateway address from the IPv6 pool
func (g *Gtp5gLink) AddIPv6Address(ipv6Addr net.IP, prefixLen int) error {
	if ipv6Addr.To4() != nil {
		return errors.New("WNC: provided address is not IPv6")
	}

	// Use ip command to add IPv6 address
	// ip -6 addr add <ipv6>/<prefixLen> dev <interface>
	addrStr := fmt.Sprintf("%s/%d", ipv6Addr.String(), prefixLen)
	cmd := exec.Command("ip", "-6", "addr", "add", addrStr, "dev", g.link.Name)

	output, err := cmd.CombinedOutput()
	if err != nil {
		// Check if address already exists (not an error)
		if len(output) > 0 && (string(output) == "RTNETLINK answers: File exists\n" ||
			string(output) == "") {
			g.log.Infof("WNC: IPv6 address %s already exists on interface %s",
				addrStr, g.link.Name)
			return nil
		}
		return errors.Wrapf(err, "WNC: failed to add IPv6 address %s to %s: %s",
			addrStr, g.link.Name, string(output))
	}

	g.log.Infof("WNC: Added IPv6 address %s to interface %s",
		addrStr, g.link.Name)
	return nil
}

func (g *Gtp5gLink) WriteTo(b []byte, addr net.Addr) (int, error) {
	return g.conn.WriteTo(b, addr)
}
