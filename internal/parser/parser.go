package parser

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Vlad-6894/network_scan/internal/model"
)

func LoadNetwork(dir string) (*model.Network, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}

	net := &model.Network{
		Devices: make(map[string]*model.Device),
		IPToDev: make(map[netip.Addr]*model.Device),
	}

	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		dev, err := ParseDeviceFile(path)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if _, exists := net.Devices[dev.Name]; exists {
			return nil, fmt.Errorf("duplicate device name: %s", dev.Name)
		}
		net.Devices[dev.Name] = dev
		for _, iface := range dev.Interfaces {
			net.IPToDev[iface.Prefix.Addr()] = dev
		}
	}

	return net, nil
}

func ParseDeviceFile(path string) (*model.Device, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	dev := &model.Device{}
	scanner := bufio.NewScanner(f)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("line %d: invalid syntax %q", lineNum, line)
		}

		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch key {
		case "device":
			dev.Name = val

		case "interface":
			fields := strings.Fields(val)
			if len(fields) != 2 {
				return nil, fmt.Errorf("line %d: expected 'interface: <name> <cidr>'", lineNum)
			}
			pfx, err := netip.ParsePrefix(fields[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid prefix %q: %w", lineNum, fields[1], err)
			}
			dev.Interfaces = append(dev.Interfaces, model.Interface{
				Name:   fields[0],
				Prefix: pfx,
			})

		case "route":
			fields := strings.Fields(val)
			if len(fields) != 3 || fields[1] != "via" {
				return nil, fmt.Errorf("line %d: expected 'route: <cidr> via <ip>'", lineNum)
			}
			dst, err := netip.ParsePrefix(fields[0])
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid dst prefix: %w", lineNum, err)
			}
			nh, err := netip.ParseAddr(fields[2])
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid next-hop ip: %w", lineNum, err)
			}
			dev.Routes = append(dev.Routes, model.Route{
				Dst:     dst.Masked(),
				NextHop: nh,
			})

		case "acl":
			rule, err := parseACL(val)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			dev.ACLs = append(dev.ACLs, rule)

		default:
			return nil, fmt.Errorf("line %d: unknown directive %q", lineNum, key)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if dev.Name == "" {
		return nil, fmt.Errorf("missing 'device:' directive")
	}
	return dev, nil
}

func parseACL(s string) (model.ACLRule, error) {
	fields := strings.Fields(s)
	if len(fields) < 5 || fields[3] != "->" {
		return model.ACLRule{}, fmt.Errorf("invalid acl format: %q", s)
	}

	var rule model.ACLRule
	switch strings.ToLower(fields[0]) {
	case "allow":
		rule.Action = model.ActionAllow
	case "deny":
		rule.Action = model.ActionDeny
	default:
		return rule, fmt.Errorf("unknown acl action %q", fields[0])
	}

	rule.Proto = strings.ToLower(fields[1])

	src, err := parseAddrOrAny(fields[2])
	if err != nil {
		return rule, fmt.Errorf("invalid acl src: %w", err)
	}
	rule.Src = src

	dst, err := parseAddrOrAny(fields[4])
	if err != nil {
		return rule, fmt.Errorf("invalid acl dst: %w", err)
	}
	rule.Dst = dst

	if len(fields) > 5 {
		if len(fields) != 7 || strings.ToLower(fields[5]) != "port" {
			return rule, fmt.Errorf("invalid acl port clause: %q", s)
		}

		p, err := strconv.ParseUint(fields[6], 10, 16)
		if err != nil {
			return rule, fmt.Errorf("invalid port %q: %w", fields[6], err)
		}
		rule.DstPort = uint16(p)
	}

	return rule, nil
}

func parseAddrOrAny(token string) (netip.Prefix, error) {
	if strings.EqualFold(token, "any") {
		return netip.Prefix{}, nil
	}
	if strings.Contains(token, "/") {
		p, err := netip.ParsePrefix(token)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(token)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
