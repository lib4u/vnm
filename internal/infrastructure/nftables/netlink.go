package nftables

import (
	"context"
	"encoding/binary"
	"fmt"

	gnft "github.com/google/nftables"

	"github.com/lib4u/vnm/internal/domain/netstate"
)

// The agent asks the kernel about its table every pass. The nft tool answers
// even `list tables` by first loading the whole ruleset — tens of thousands of
// set elements, some 30 MB and 0.15 s a call — so these small questions go
// over netlink, which returns only the objects asked for.

// Present reports whether the agent's table exists.
func (f *Firewall) Present(context.Context) (bool, error) {
	conn, err := gnft.New()
	if err != nil {
		return false, fmt.Errorf("nftables netlink: %w", err)
	}
	tables, err := conn.ListTablesOfFamily(gnft.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == TableName {
			return true, nil
		}
	}
	return false, nil
}

// Counters returns the packet counts of the agent's named counters. Only first
// packets of connections reach them, so a count is a number of connections.
//
// A kernel whose rules cannot reference named counters counts nothing: the
// counters exist and stay zero, so none is reported rather than false zeros.
func (f *Firewall) Counters(ctx context.Context) (map[string]uint64, error) {
	if !f.kernelFeatures(ctx).NamedCounters {
		return map[string]uint64{}, nil
	}
	conn, err := gnft.New()
	if err != nil {
		return nil, fmt.Errorf("nftables netlink: %w", err)
	}
	objs, err := conn.GetObjects(&gnft.Table{Name: TableName, Family: gnft.TableFamilyINet})
	if err != nil {
		return nil, fmt.Errorf("list counters: %w", err)
	}
	counters := map[string]uint64{}
	for _, o := range objs {
		if c, ok := o.(*gnft.CounterObj); ok {
			counters[c.Name] = c.Packets
		}
	}
	return counters, nil
}

// Health reads the health the kernel holds from the health sets. ok is false
// when the sets hold what no health written by SetHealth leaves behind: a mark
// of no exit slot, or DNS redirected to the resolver and IPv4 failed over at
// once — or neither.
func (f *Firewall) Health(context.Context) (h netstate.Health, ok bool, err error) {
	conn, err := gnft.New()
	if err != nil {
		return netstate.Health{}, false, fmt.Errorf("nftables netlink: %w", err)
	}
	table := &gnft.Table{Name: TableName, Family: gnft.TableFamilyINet}
	keys := func(name string) ([][]byte, error) {
		set, err := conn.GetSetByName(table, name)
		if err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
		elems, err := conn.GetSetElements(set)
		if err != nil {
			return nil, fmt.Errorf("set %s elements: %w", name, err)
		}
		out := make([][]byte, 0, len(elems))
		for _, e := range elems {
			out = append(out, e.Key)
		}
		return out, nil
	}

	dead, err := keys(setDeadExits)
	if err != nil {
		return netstate.Health{}, false, err
	}
	marks := make([]uint64, 0, len(dead))
	for _, k := range dead {
		if len(k) < 4 {
			return netstate.Health{}, false, fmt.Errorf("set %s: element of %d bytes", setDeadExits, len(k))
		}
		// A mark is in host byte order, as the meta and ct expressions read it.
		marks = append(marks, uint64(binary.NativeEndian.Uint32(k)))
	}
	h.DeadSlots = slotsOf(marks)

	ports, err := keys(setDNSPorts)
	if err != nil {
		return netstate.Health{}, false, err
	}
	for _, k := range ports {
		// A port is in network byte order.
		h.ResolverUp = h.ResolverUp || len(k) >= 2 && binary.BigEndian.Uint16(k) == dnsPort
	}
	failover, err := keys(setFailover)
	if err != nil {
		return netstate.Health{}, false, err
	}
	return h, len(h.DeadSlots) == len(marks) && h.ResolverUp != (len(failover) > 0), nil
}
