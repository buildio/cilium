// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

// Modified by Build.io: health-aware gateway selection for multi-gateway
// policies (new file).

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

// gatewayHealth is the probe state of one gateway, with hysteresis.
type gatewayHealth struct {
	healthy   bool
	probing   bool
	failures  int
	successes int
}

// observe records one probe result and reports whether the state changed.
func (h *gatewayHealth) observe(ok bool, failureThreshold, successThreshold int) bool {
	if ok {
		h.failures = 0
		h.successes++
		if !h.healthy && h.successes >= successThreshold {
			h.healthy = true
			return true
		}
		return false
	}
	h.successes = 0
	h.failures++
	if h.healthy && h.failures >= failureThreshold {
		h.healthy = false
		return true
	}
	return false
}

// healthChecker probes the remote gateway nodes of all egress gateway
// policies. Gateways start healthy, so an agent restart does not move traffic.
type healthChecker struct {
	logger   *slog.Logger
	cfg      Config
	probe    func(ctx context.Context, addr netip.Addr) error
	onChange func()

	mu       lock.Mutex
	gateways map[netip.Addr]*gatewayHealth
}

func newHealthChecker(logger *slog.Logger, cfg Config, port int, onChange func()) *healthChecker {
	return &healthChecker{
		logger:   logger,
		cfg:      cfg,
		probe:    httpHelloProbe(port),
		onChange: onChange,
		gateways: make(map[netip.Addr]*gatewayHealth),
	}
}

// httpHelloProbe returns a probe that GETs /hello from the cilium-health
// responder that the agent serves on the node IP (--cluster-health-port).
func httpHelloProbe(port int) func(ctx context.Context, addr netip.Addr) error {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	return func(ctx context.Context, addr netip.Addr) error {
		url := "http://" + netip.AddrPortFrom(addr, uint16(port)).String() + "/hello"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected status code %d", resp.StatusCode)
		}
		return nil
	}
}

// healthy reports whether addr is usable. Unknown gateways count as healthy.
func (hc *healthChecker) healthy(addr netip.Addr) bool {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	h, ok := hc.gateways[addr]
	return !ok || h.healthy
}

// setTargets replaces the set of probed gateways.
func (hc *healthChecker) setTargets(addrs sets.Set[netip.Addr]) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	for addr := range hc.gateways {
		if !addrs.Has(addr) {
			delete(hc.gateways, addr)
		}
	}
	for addr := range addrs {
		if _, ok := hc.gateways[addr]; !ok {
			hc.gateways[addr] = &gatewayHealth{healthy: true}
		}
	}
}

// run probes every target once per interval until ctx is done. A target is
// not probed again while its previous probe is still in flight.
func (hc *healthChecker) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	ticker := time.NewTicker(hc.cfg.EgressGatewayHealthcheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		hc.mu.Lock()
		for addr, h := range hc.gateways {
			if h.probing {
				continue
			}
			h.probing = true
			wg.Go(func() {
				pctx, cancel := context.WithTimeout(ctx, hc.cfg.EgressGatewayHealthcheckTimeout)
				err := hc.probe(pctx, addr)
				cancel()
				if ctx.Err() == nil {
					hc.report(addr, h, err)
				}
			})
		}
		hc.mu.Unlock()
	}
}

func (hc *healthChecker) report(addr netip.Addr, h *gatewayHealth, err error) {
	hc.mu.Lock()
	h.probing = false
	changed := hc.gateways[addr] == h &&
		h.observe(err == nil, hc.cfg.EgressGatewayHealthcheckFailureThreshold, hc.cfg.EgressGatewayHealthcheckSuccessThreshold)
	healthy := h.healthy
	hc.mu.Unlock()

	if !changed {
		return
	}
	if healthy {
		hc.logger.Info("Egress gateway is healthy again", logfields.GatewayIP, addr)
	} else {
		hc.logger.Warn("Egress gateway is unhealthy, removing it from selection",
			logfields.GatewayIP, addr,
			logfields.Error, err,
		)
	}
	hc.onChange()
}

// rendezvousWeight is the highest-random-weight score of a gateway for an
// endpoint: removing a gateway only moves the endpoints that it had.
func rendezvousWeight(endpointUID types.UID, gatewayIP netip.Addr) uint64 {
	h := fnv.New64a()
	h.Write([]byte(endpointUID))
	h.Write(gatewayIP.AsSlice())
	x := h.Sum64()
	// splitmix64 finalizer, since FNV mixes the last bytes poorly.
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// selectGateway picks the gateway for an endpoint when health checking is on:
//   - if the local node is a gateway of the policy, the local node. A gateway
//     node must SNAT traffic from all endpoints of the policy, because other
//     nodes can see a different set of healthy gateways.
//   - else the healthy gateway with the highest rendezvous weight.
//   - if no gateway is healthy, all gateways are candidates, so that a probe
//     outage does not drop all traffic.
func selectGateway(gwcs []gatewayConfig, endpointUID types.UID, healthy func(netip.Addr) bool) *gatewayConfig {
	for i := range gwcs {
		if gwcs[i].localNodeConfiguredAsGateway {
			return &gwcs[i]
		}
	}

	pick := func(useHealth bool) *gatewayConfig {
		var best *gatewayConfig
		var bestWeight uint64
		for i := range gwcs {
			if useHealth && !healthy(gwcs[i].gatewayIP) {
				continue
			}
			w := rendezvousWeight(endpointUID, gwcs[i].gatewayIP)
			if best == nil || w > bestWeight {
				best, bestWeight = &gwcs[i], w
			}
		}
		return best
	}

	if gw := pick(true); gw != nil {
		return gw
	}
	return pick(false)
}

// healthcheckTargets returns the remote gateway IPs of all policies.
func healthcheckTargets(configs map[policyID]*PolicyConfig) sets.Set[netip.Addr] {
	targets := sets.New[netip.Addr]()
	for _, pc := range configs {
		for _, gwc := range pc.gatewayConfigs {
			if gwc.gatewayIP != GatewayNotFoundIPv4 && !gwc.localNodeConfiguredAsGateway {
				targets.Insert(gwc.gatewayIP)
			}
		}
	}
	return targets
}
