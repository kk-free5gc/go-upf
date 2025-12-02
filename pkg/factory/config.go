package factory

import (
	"time"

	"github.com/davecgh/go-spew/spew"

	"github.com/free5gc/go-upf/internal/logger"
)

const (
	UpfDefaultConfigPath = "./config/upfcfg.yaml"
	UpfDefaultIPv4       = "127.0.0.8"
	UpfPfcpDefaultPort   = 8805
	UpfGtpDefaultPort    = 2152
	UpfHttpDefaultPort   = 8080 // WNC: HTTP service for RA injection (Phase 3.2.4)
)

type Config struct {
	Version                  string                               `yaml:"version"     valid:"required,in(1.0.3)"`
	Description              string                               `yaml:"description" valid:"optional"`
	Pfcp                     *Pfcp                                `yaml:"pfcp"        valid:"required"`
	Gtpu                     *Gtpu                                `yaml:"gtpu"        valid:"required"`
	DnnList                  []DnnList                            `yaml:"dnnList"     valid:"required"`
	Logger                   *Logger                              `yaml:"logger"      valid:"required"`
	RouterAdvertisements     map[string]*RouterAdvertisementProfile `yaml:"routerAdvertisements" valid:"optional"`
	HttpService              *HttpService                         `yaml:"httpService" valid:"optional"` // WNC: HTTP service config (Phase 3.2.4)
}

type Pfcp struct {
	Addr           string        `yaml:"addr"           valid:"required,host"`
	NodeID         string        `yaml:"nodeID"         valid:"required,host"`
	RetransTimeout time.Duration `yaml:"retransTimeout" valid:"required"`
	MaxRetrans     uint8         `yaml:"maxRetrans"     valid:"optional"`
}

type Gtpu struct {
	Forwarder string   `yaml:"forwarder" valid:"required,in(gtp5g)"`
	IfList    []IfInfo `yaml:"ifList"    valid:"optional"`
}

type IfInfo struct {
	Addr       string `yaml:"addr"       valid:"required,host"`
	Type       string `yaml:"type"       valid:"required,in(N3|N9)"`
	Name       string `yaml:"name"       valid:"optional"`
	IfName     string `yaml:"ifname"     valid:"optional"`
	MTU        uint32 `yaml:"mtu"        valid:"optional"`
	Addr6      string `yaml:"addr6"      valid:"optional,ipv6"`
	LinkLocal  string `yaml:"linkLocal"  valid:"optional,ipv6"`
	RaProfile  string `yaml:"raProfile"  valid:"optional"`
}

type DnnList struct {
	Dnn       string      `yaml:"dnn"       valid:"required"`
	Cidr      string      `yaml:"cidr"      valid:"optional,cidr"`  // IPv4 pool
	NatIfName string      `yaml:"natifname" valid:"optional"`
	IPv6      *IPv6Pool   `yaml:"ipv6"      valid:"optional"`       // IPv6 pool
	Snssai    *Snssai     `yaml:"snssai"    valid:"optional"`       // Optional S-NSSAI for logging
}

// Snssai represents S-NSSAI (Single Network Slice Selection Assistance Information)
type Snssai struct {
	Sst int32  `yaml:"sst" valid:"required"` // Slice/Service Type (0-255)
	Sd  string `yaml:"sd"  valid:"optional"` // Slice Differentiator (6 hex digits, optional)
}

// IPv6Pool defines IPv6 address pool configuration for a DNN
type IPv6Pool struct {
	Prefix                 string   `yaml:"prefix"                 valid:"required,cidr"`
	UePrefixLength         int      `yaml:"uePrefixLength"         valid:"optional"`
	Allocation             string   `yaml:"allocation"             valid:"optional,in(random|delegated|manual)"`
	RaProfile              string   `yaml:"raProfile"              valid:"optional"`
	DelegatedPrefixLength  int      `yaml:"delegatedPrefixLength"  valid:"optional"`
	StaticPrefixes         []string `yaml:"staticPrefixes"         valid:"optional"`
}

// RouterAdvertisementProfile defines Router Advertisement configuration for IPv6
type RouterAdvertisementProfile struct {
	Enable          bool     `yaml:"enable"          valid:"optional"`
	RouterAddress   string   `yaml:"routerAddress"   valid:"optional,ipv6"`
	PrefixLength    int      `yaml:"prefixLength"    valid:"optional"`
	LinkMtu         uint32   `yaml:"linkMtu"         valid:"optional"`
	Flags           uint8    `yaml:"flags"           valid:"optional"`
	Lifetime        uint32   `yaml:"lifetime"        valid:"optional"`
	ReachableTimer  uint32   `yaml:"reachableTimer"  valid:"optional"`
	RetransTimer    uint32   `yaml:"retransTimer"    valid:"optional"`
	DNS             []string `yaml:"dns"             valid:"optional"`
}

type Logger struct {
	Enable       bool   `yaml:"enable"       valid:"optional"`
	Level        string `yaml:"level"        valid:"required,in(trace|debug|info|warn|error|fatal|panic|wnc_trace)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"optional"`
}

// WNC: HttpService configuration for Router Advertisement injection (Phase 3.2.4)
type HttpService struct {
	Enable bool   `yaml:"enable" valid:"optional"` // Enable HTTP endpoint for RA injection
	Addr   string `yaml:"addr"   valid:"optional,host"`
	Port   uint16 `yaml:"port"   valid:"optional"`
}

func (c *Config) GetVersion() string {
	return c.Version
}

func (c *Config) Print() {
	spew.Config.Indent = "\t"
	str := spew.Sdump(c)
	logger.CfgLog.Infof("==================================================")
	logger.CfgLog.Infof("%s", str)
	logger.CfgLog.Infof("==================================================")
}
