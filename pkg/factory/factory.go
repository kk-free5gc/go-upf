package factory

import (
	"net"
	"os"

	"github.com/asaskevich/govalidator"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v2"

	"github.com/free5gc/go-upf/internal/logger"
)

// TODO: Support configuration update from REST api
func InitConfigFactory(f string, cfg *Config) error {
	if f == "" {
		// Use default config path
		f = UpfDefaultConfigPath
	}

	if content, err := os.ReadFile(f); err != nil {
		return errors.Errorf("[Factory] %+v", err)
	} else {
		logger.CfgLog.Infof("Read config from [%s]", f)
		if yamlErr := yaml.Unmarshal(content, cfg); yamlErr != nil {
			return errors.Errorf("[Factory] %+v", yamlErr)
		}
	}

	return nil
}

func ReadConfig(cfgPath string) (*Config, error) {
	cfg := &Config{}
	err := InitConfigFactory(cfgPath, cfg)
	if err != nil {
		return nil, errors.Errorf("ReadConfig [%s] Error: %+v", cfgPath, err)
	}

	govalidator.TagMap["cidr"] = govalidator.Validator(func(str string) bool {
		return govalidator.IsCIDR(str)
	})
	_, err = govalidator.ValidateStruct(cfg)
	if err != nil {
		logger.CfgLog.Errorf("[-- PLEASE REFER TO SAMPLE CONFIG FILE COMMENTS --]")
		return nil, err
	}

	// WNC: Validate each DNN has at least one pool (IPv4 or IPv6)
	for i, dnn := range cfg.DnnList {
		if dnn.Cidr == "" && dnn.IPv6 == nil {
			return nil, errors.Errorf("WNC: DnnList[%d] (dnn: %s) must have at least one pool configured (cidr for IPv4 or ipv6 for IPv6)", i, dnn.Dnn)
		}
	}

	// WNC: Validate Router Advertisement profiles referenced by interfaces exist
	for i, gtpuIf := range cfg.Gtpu.IfList {
		if gtpuIf.RaProfile != "" {
			if cfg.RouterAdvertisements == nil || cfg.RouterAdvertisements[gtpuIf.RaProfile] == nil {
				return nil, errors.Errorf("WNC: Gtpu.IfList[%d] references RA profile '%s' which does not exist in routerAdvertisements", i, gtpuIf.RaProfile)
			}
		}
	}

	// WNC: Validate Router Advertisement profiles referenced by IPv6 pools exist
	for i, dnn := range cfg.DnnList {
		if dnn.IPv6 != nil && dnn.IPv6.RaProfile != "" {
			if cfg.RouterAdvertisements == nil || cfg.RouterAdvertisements[dnn.IPv6.RaProfile] == nil {
				return nil, errors.Errorf("WNC: DnnList[%d] (dnn: %s) IPv6 pool references RA profile '%s' which does not exist in routerAdvertisements", i, dnn.Dnn, dnn.IPv6.RaProfile)
			}
		}
	}

	// WNC: Log successful validation summary
	ipv4Count := 0
	ipv6Count := 0
	dualStackCount := 0
	for _, dnn := range cfg.DnnList {
		hasIPv4 := dnn.Cidr != ""
		hasIPv6 := dnn.IPv6 != nil
		if hasIPv4 && hasIPv6 {
			dualStackCount++
		} else if hasIPv4 {
			ipv4Count++
		} else if hasIPv6 {
			ipv6Count++
		}
	}
	logger.CfgLog.Infof("WNC: Validated %d DNN configurations (IPv4-only: %d, IPv6-only: %d, dual-stack: %d)",
		len(cfg.DnnList), ipv4Count, ipv6Count, dualStackCount)
	if cfg.RouterAdvertisements != nil {
		logger.CfgLog.Infof("WNC: Loaded %d Router Advertisement profiles", len(cfg.RouterAdvertisements))
	}

	_, err = net.ResolveIPAddr("ip4", cfg.Pfcp.NodeID)
	if err != nil {
		return nil, errors.Errorf("cfg.Pfcp.NodeID[%s] can't be resolved", cfg.Pfcp.NodeID)
	}

	cfg.Print()
	return cfg, nil
}
