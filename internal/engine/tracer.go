package engine

import (
	"fmt"
	"net/netip"

	model "github.com/Vlad-6894/network_scan/internal/model"
)

func Trace(net *model.Network, pkt model.Packet) model.TraceResult {
	curr := findIngressDevice(net, pkt.SrcIP)
	if curr == nil {
		return model.TraceResult{
			Status: model.StatusUnreachable,
			Reason: fmt.Sprintf("no ingress device owns subnet for src %s", pkt.SrcIP),
		}
	}

	visited := make(map[string]bool)
	var path []string

	for {
		path = append(path, curr.Name)

		if visited[curr.Name] {
			return model.TraceResult{
				Status: model.StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("routing loop detected at %s", curr.Name),
			}
		}
		visited[curr.Name] = true

		// 1. Проверка ACL на устройстве (если правила заданы)
		if allowed, reason := evaluateACLs(curr, pkt); !allowed {
			return model.TraceResult{
				Status: model.StatusDenied,
				Path:   path,
				Reason: reason,
			}
		}

		// 2. Поиск лучшего маршрута (Longest Prefix Match)
		nextHop, isDirect, found := lookupRoute(curr, pkt.DstIP)
		if !found {
			return model.TraceResult{
				Status: model.StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("no route to %s on %s", pkt.DstIP, curr.Name),
			}
		}

		// 3. Если назначение в direct-подсети текущего устройства — доставлено
		if isDirect {
			return model.TraceResult{
				Status: model.StatusAllowed,
				Path:   path,
			}
		}

		// 4. Проверяем, что next-hop находится в одной из direct-подсетей текущего устройства
		if !isDirectlyConnected(curr, nextHop) {
			return model.TraceResult{
				Status: model.StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("next-hop %s is not directly reachable from %s", nextHop, curr.Name),
			}
		}

		// 5. Переход на следующее устройство
		nextDev, ok := net.IPToDev[nextHop]
		if !ok {
			return model.TraceResult{
				Status: model.StatusUnreachable,
				Path:   path,
				Reason: fmt.Sprintf("next-hop %s not found in topology", nextHop),
			}
		}
		curr = nextDev
	}
}

func findIngressDevice(net *model.Network, src netip.Addr) *model.Device {
	var bestDev *model.Device
	bestBits := -1

	for _, dev := range net.Devices {
		for _, iface := range dev.Interfaces {
			if iface.Prefix.Contains(src) && iface.Prefix.Bits() > bestBits {
				bestBits = iface.Prefix.Bits()
				bestDev = dev
			}
		}
	}
	return bestDev
}

func lookupRoute(dev *model.Device, dst netip.Addr) (nextHop netip.Addr, isDirect bool, found bool) {
	bestBits := -1

	// Проверяем direct-подсети
	for _, iface := range dev.Interfaces {
		if iface.Prefix.Contains(dst) && iface.Prefix.Bits() > bestBits {
			bestBits = iface.Prefix.Bits()
			nextHop = netip.Addr{}
			isDirect = true
			found = true
		}
	}

	// Проверяем статические маршруты (при равной маске direct выигрывает за счёт строгого >)
	for _, r := range dev.Routes {
		if r.Dst.Contains(dst) && r.Dst.Bits() > bestBits {
			bestBits = r.Dst.Bits()
			nextHop = r.NextHop
			isDirect = false
			found = true
		}
	}

	return nextHop, isDirect, found
}

func isDirectlyConnected(dev *model.Device, ip netip.Addr) bool {
	for _, iface := range dev.Interfaces {
		if iface.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func evaluateACLs(dev *model.Device, pkt model.Packet) (bool, string) {
	if len(dev.ACLs) == 0 {
		return true, ""
	}

	for i, rule := range dev.ACLs {
		if matchRule(rule, pkt) {
			if rule.Action == model.ActionAllow {
				return true, ""
			}
			return false, fmt.Sprintf("denied by %s ACL rule #%d", dev.Name, i+1)
		}
	}

	return false, fmt.Sprintf("implicit deny on %s", dev.Name)
}

func matchRule(rule model.ACLRule, pkt model.Packet) bool {
	if rule.Proto != "ip" && rule.Proto != pkt.Proto {
		return false
	}
	if rule.Src.IsValid() && !rule.Src.Contains(pkt.SrcIP) {
		return false
	}
	if rule.Dst.IsValid() && !rule.Dst.Contains(pkt.DstIP) {
		return false
	}
	if rule.DstPort != 0 && rule.DstPort != pkt.DstPort {
		return false
	}
	return true
}
