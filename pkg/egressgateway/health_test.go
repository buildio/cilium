// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

// Modified by Build.io: tests for egress gateway health checking (new file).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/time"
)

func TestGatewayHealthHysteresis(t *testing.T) {
	h := &gatewayHealth{healthy: true}
	steps := []struct {
		ok, changed, healthy bool
	}{
		{false, false, true}, // 1 failure
		{true, false, true},  // reset
		{false, false, true}, // 1 failure
		{false, true, false}, // 2 failures: unhealthy
		{false, false, false},
		{true, false, false}, // 1 success
		{false, false, false},
		{true, false, false},
		{true, true, true}, // 2 successes: healthy
		{true, false, true},
	}
	for i, s := range steps {
		require.Equal(t, s.changed, h.observe(s.ok, 2, 2), "step %d", i)
		require.Equal(t, s.healthy, h.healthy, "step %d", i)
	}
}

func testGateways(ips ...string) []gatewayConfig {
	gwcs := make([]gatewayConfig, 0, len(ips))
	for _, ip := range ips {
		gwcs = append(gwcs, gatewayConfig{gatewayIP: netip.MustParseAddr(ip), egressIP4: netip.IPv4Unspecified()})
	}
	return gwcs
}

func allHealthy(netip.Addr) bool { return true }

func TestRendezvousStability(t *testing.T) {
	gwcs := testGateways("192.168.1.1", "192.168.1.2", "192.168.1.3")
	without2 := testGateways("192.168.1.1", "192.168.1.3")
	with4 := testGateways("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4")

	counts := map[netip.Addr]int{}
	const n = 3000
	for i := range n {
		uid := types.UID(fmt.Sprintf("ep-%d", i))
		gw := selectGateway(gwcs, uid, allHealthy).gatewayIP
		counts[gw]++

		// Removing a gateway moves only the endpoints of that gateway.
		gwWithout := selectGateway(without2, uid, allHealthy).gatewayIP
		if gw != netip.MustParseAddr("192.168.1.2") {
			require.Equal(t, gw, gwWithout)
		}

		// Adding a gateway moves endpoints only to the new gateway.
		gwWith := selectGateway(with4, uid, allHealthy).gatewayIP
		if gwWith != netip.MustParseAddr("192.168.1.4") {
			require.Equal(t, gw, gwWith)
		}

		// The gateway order does not matter.
		reversed := []gatewayConfig{gwcs[2], gwcs[1], gwcs[0]}
		require.Equal(t, gw, selectGateway(reversed, uid, allHealthy).gatewayIP)
	}
	for gw, c := range counts {
		require.Greater(t, c, n/4, "gateway %s gets too few endpoints", gw)
	}
}

func TestSelectGateway(t *testing.T) {
	gw1, gw2 := netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.168.1.2")
	uid := types.UID("ep-1")

	// Source node: an unhealthy gateway is never selected.
	for i := range 100 {
		uid := types.UID(fmt.Sprintf("ep-%d", i))
		gw := selectGateway(testGateways("192.168.1.1", "192.168.1.2"), uid, func(a netip.Addr) bool { return a != gw2 })
		require.Equal(t, gw1, gw.gatewayIP)
	}

	// Source node: no healthy gateway falls back to all gateways.
	none := func(netip.Addr) bool { return false }
	require.Equal(t,
		selectGateway(testGateways("192.168.1.1", "192.168.1.2"), uid, allHealthy).gatewayIP,
		selectGateway(testGateways("192.168.1.1", "192.168.1.2"), uid, none).gatewayIP)

	// Gateway node: the local gateway is selected for all endpoints, also when
	// the hash or the health state points to another gateway.
	for _, local := range []int{0, 1} {
		gwcs := testGateways("192.168.1.1", "192.168.1.2")
		gwcs[local].localNodeConfiguredAsGateway = true
		gwcs[local].egressIP4 = netip.MustParseAddr("192.168.101.1")
		for i := range 100 {
			uid := types.UID(fmt.Sprintf("ep-%d", i))
			gw := selectGateway(gwcs, uid, none)
			require.Equal(t, gwcs[local].gatewayIP, gw.gatewayIP)
			require.Equal(t, netip.MustParseAddr("192.168.101.1"), gw.egressIP4)
		}
	}
}

// TestForEachEndpointAndCIDRDisagreement simulates the maps of three agents:
// a source node that sees gw2 as unhealthy, and the two gateway nodes. The
// gateway that the source node selects always has an SNAT entry (gateway IP set,
// egress IP valid) for the endpoint in its own map.
func TestForEachEndpointAndCIDRDisagreement(t *testing.T) {
	dst := netip.MustParsePrefix("1.1.1.0/24")
	newConfig := func(local int) *PolicyConfig {
		gwcs := testGateways("192.168.1.1", "192.168.1.2")
		if local >= 0 {
			gwcs[local].localNodeConfiguredAsGateway = true
			gwcs[local].egressIP4 = netip.MustParseAddr(fmt.Sprintf("192.168.10%d.1", local+1))
		}
		pc := &PolicyConfig{dstCIDRs: []netip.Prefix{dst}, gatewayConfigs: gwcs, matchedEndpoints: map[endpointID]*endpointMetadata{}}
		for i := range 50 {
			id := types.UID(fmt.Sprintf("ep-%d", i))
			pc.matchedEndpoints[id] = &endpointMetadata{id: id, ips: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}}
		}
		return pc
	}
	type entry struct{ gatewayIP, egressIP netip.Addr }
	mapOf := func(pc *PolicyConfig, healthy func(netip.Addr) bool) map[netip.Addr]entry {
		m := map[netip.Addr]entry{}
		pc.forEachEndpointAndCIDR(healthy, func(ep netip.Addr, _ netip.Prefix, _ bool, gwc *gatewayConfig) {
			m[ep] = entry{gwc.gatewayIP, gwc.egressIP4}
		})
		return m
	}

	gw2 := netip.MustParseAddr("192.168.1.2")
	source := mapOf(newConfig(-1), func(a netip.Addr) bool { return a != gw2 })
	gateways := []map[netip.Addr]entry{
		mapOf(newConfig(0), allHealthy),
		mapOf(newConfig(1), func(netip.Addr) bool { return false }),
	}
	for ep, e := range source {
		require.Equal(t, netip.MustParseAddr("192.168.1.1"), e.gatewayIP)
		for i, gwMap := range gateways {
			require.Equal(t, testGateways("192.168.1.1", "192.168.1.2")[i].gatewayIP, gwMap[ep].gatewayIP)
			require.True(t, gwMap[ep].egressIP.IsValid() && !gwMap[ep].egressIP.IsUnspecified())
		}
	}

	// With health checking disabled the upstream modulo assignment is kept.
	pc := newConfig(0)
	for ep, e := range mapOf(pc, nil) {
		var id types.UID
		for _, m := range pc.matchedEndpoints {
			if m.ips[0] == ep {
				id = m.id
			}
		}
		require.Equal(t, pc.gatewayConfigs[computeEndpointHash(id)%2].gatewayIP, e.gatewayIP)
	}
}

func TestHealthCheckerRun(t *testing.T) {
	gw1, gw2 := netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.168.1.2")
	var down lock.Map[netip.Addr, bool]
	var changes atomic.Int32

	cfg := defaultConfig
	cfg.EgressGatewayHealthcheckInterval = 5 * time.Millisecond
	hc := newHealthChecker(hivetest.Logger(t), cfg, 4240, func() { changes.Add(1) })
	hc.probe = func(_ context.Context, addr netip.Addr) error {
		if d, _ := down.Load(addr); d {
			return fmt.Errorf("down")
		}
		return nil
	}
	hc.setTargets(sets.New(gw1, gw2))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { hc.run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	require.True(t, hc.healthy(gw1) && hc.healthy(gw2))
	down.Store(gw2, true)
	require.Eventually(t, func() bool { return !hc.healthy(gw2) }, 5*time.Second, 5*time.Millisecond)
	require.True(t, hc.healthy(gw1))
	require.Eventually(t, func() bool { return changes.Load() == 1 }, 5*time.Second, 5*time.Millisecond)

	down.Store(gw2, false)
	require.Eventually(t, func() bool { return hc.healthy(gw2) }, 5*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return changes.Load() == 2 }, 5*time.Second, 5*time.Millisecond)

	// Removed targets are forgotten and count as healthy.
	down.Store(gw1, true)
	hc.setTargets(sets.New(gw2))
	require.True(t, hc.healthy(gw1))
}

func TestHTTPHelloProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hello" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	addrPort := netip.MustParseAddrPort(srv.Listener.Addr().String())

	probe := httpHelloProbe(int(addrPort.Port()))
	require.NoError(t, probe(t.Context(), addrPort.Addr()))

	srv.Close()
	require.Error(t, probe(t.Context(), addrPort.Addr()))
}

func TestHealthcheckTargets(t *testing.T) {
	gwcs := testGateways("192.168.1.1", "192.168.1.2", GatewayNotFoundIPv4.String())
	gwcs[0].localNodeConfiguredAsGateway = true
	targets := healthcheckTargets(map[policyID]*PolicyConfig{{Name: "p"}: {gatewayConfigs: gwcs}})
	require.Equal(t, sets.New(netip.MustParseAddr("192.168.1.2")), targets)
}
