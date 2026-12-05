package model

import "net/netip"

type Status string

const (
	StatusAllowed     Status = "ALLOWED"
	StatusDenied      Status = "DENIED"
	StatusUnreachable Status = "UNREACHABLE"
)

type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

type Interface struct {
	Name   string
	Prefix netip.Prefix
}

type Route struct {
	Dst     netip.Prefix
	NextHop netip.Addr
}

type ACLRule struct {
	Action  Action
	Proto   string
	Src     netip.Prefix
	Dst     netip.Prefix
	DstPort uint16
}

type Device struct {
	Name       string
	Interfaces []Interface
	Routes     []Route
	ACLs       []ACLRule
}

type Network struct {
	Devices map[string]*Device
	IPToDev map[netip.Addr]*Device
}

type Packet struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	Proto   string
	DstPort uint16
}

type TraceResult struct {
	Status Status
	Path   []string
	Reason string
}
