// Copyright (C) 2026 The GoBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateRole(t *testing.T) {
	const (
		localAS  = 65000
		memberAS = 65010
		peerAS   = 65001
	)
	fsm := &fsm{gConf: &oc.Global{
		Config: oc.GlobalConfig{As: localAS},
		Confederation: oc.Confederation{Config: oc.ConfederationConfig{
			Enabled: true, Identifier: 100, MemberAsList: []uint32{memberAS},
		}},
	}}
	validate := func(local oc.BgpRole, strict bool, as uint32, roles ...bgp.BGPRole) error {
		open := &bgp.BGPOpen{}
		// One capability in each optional parameter, as some speakers do.
		for _, r := range roles {
			open.OptParams = append(open.OptParams, bgp.NewOptionParameterCapability(
				[]bgp.ParameterCapabilityInterface{bgp.NewCapRouteRefresh(), bgp.NewCapRole(r)}))
		}
		return fsm.validateRole(open, &oc.Neighbor{Config: oc.NeighborConfig{
			LocalAs: localAS, LocalRole: local, LocalRoleStrict: strict,
		}}, as)
	}
	requireSubcode := func(t *testing.T, err error, subcode uint8) {
		t.Helper()
		var e *bgp.MessageError
		require.ErrorAs(t, err, &e)
		assert.Equal(t, uint8(bgp.BGP_ERROR_OPEN_MESSAGE_ERROR), e.TypeCode)
		assert.Equal(t, subcode, e.SubTypeCode)
	}

	// Table 2 of RFC 9234, written out so that it does not use the code under test.
	allowed := map[oc.BgpRole]bgp.BGPRole{
		oc.BGP_ROLE_PROVIDER:  3,
		oc.BGP_ROLE_RS:        2,
		oc.BGP_ROLE_RS_CLIENT: 1,
		oc.BGP_ROLE_CUSTOMER:  0,
		oc.BGP_ROLE_PEER:      4,
	}
	require.Len(t, allowed, len(oc.BgpRoleToIntMap))
	for local, want := range allowed {
		for _, remote := range []bgp.BGPRole{0, 1, 2, 3, 4, 5, 255} {
			err := validate(local, false, peerAS, remote)
			if remote == want {
				assert.NoError(t, err, "%s and %s", local, remote)
			} else {
				requireSubcode(t, err, bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
			}
		}
		assert.NoError(t, validate(local, false, peerAS), "%s without a role of the peer", local)
		requireSubcode(t, validate(local, true, peerAS), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
		assert.NoError(t, validate(local, true, peerAS, want, want), "%s with the same role twice", local)
		requireSubcode(t, validate(local, false, localAS, want), bgp.BGP_ERROR_SUB_BAD_PEER_AS)
		requireSubcode(t, validate(local, false, memberAS, want), bgp.BGP_ERROR_SUB_BAD_PEER_AS)
	}

	requireSubcode(t, validate(oc.BGP_ROLE_CUSTOMER, false, peerAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)

	assert.NoError(t, validate("", false, peerAS))
	assert.NoError(t, validate("", false, peerAS, bgp.BGP_ROLE_PROVIDER))
	requireSubcode(t, validate("", false, peerAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
	assert.NoError(t, validate("", false, localAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER))
}

const roleTestLocalAS = 65000

type roleTestPeer struct {
	t    *testing.T
	peer *peer
	conn *MockConnection
	as   uint32
}

func newRoleTestServer(t *testing.T) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: roleTestLocalAS, RouterId: "192.168.1.1", ListenPort: -1},
	}))
	t.Cleanup(func() { require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{})) })
	return s
}

// connectRoleTestPeer adds conf to s, and opens a session from a peer of the AS
// as that sends roles.
func connectRoleTestPeer(t *testing.T, s *BgpServer, conf *oc.Neighbor, as uint32, roles ...bgp.BGPRole) *roleTestPeer {
	t.Helper()
	addr := conf.Config.NeighborAddress
	conf.Transport.Config.PassiveMode = true
	require.NoError(t, s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(conf)}))
	p := &roleTestPeer{t: t, peer: s.neighborMap[addr], conn: NewMockConnection(), as: as}
	p.conn.SetRemoteAddr(addr.String())
	// SetRemoteAddr sets an IPv4-mapped local address. As a next hop that is an
	// IPv6 one, which is not sent to a peer without the capability.
	p.conn.localAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.0.0.254:179"))

	require.Eventually(t, func() bool { return p.peer.State() == bgp.BGP_FSM_ACTIVE }, 10*time.Second, 5*time.Millisecond)
	p.peer.fsm.connCh <- p.conn
	caps := []bgp.ParameterCapabilityInterface{
		bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC),
		bgp.NewCapFourOctetASNumber(as),
	}
	for _, role := range roles {
		caps = append(caps, bgp.NewCapRole(role))
	}
	open, err := bgp.NewBGPOpenMessage(bgp.AS_TRANS, 90, addr, []bgp.OptionParameterInterface{bgp.NewOptionParameterCapability(caps)})
	require.NoError(t, err)
	p.conn.PushBgpMessage(open)
	p.conn.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
	return p
}

func TestLocalRoleSession(t *testing.T) {
	for _, tt := range []struct {
		name    string
		role    oc.BgpRole
		strict  bool
		peerAS  uint32
		unknown bool // peer-as is not configured
		roles   []bgp.BGPRole
		reason  api.PeerState_DisconnectReason
		subcode uint8
	}{
		{name: "matching roles", role: oc.BGP_ROLE_CUSTOMER, strict: true, peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_PROVIDER}},
		{name: "peer without a role", role: oc.BGP_ROLE_CUSTOMER, peerAS: 65001},
		{name: "no local role", peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_PROVIDER}},
		{name: "unknown peer AS that is external", role: oc.BGP_ROLE_CUSTOMER, peerAS: 65001, unknown: true},
		{
			name: "peer without a role in strict mode", role: oc.BGP_ROLE_CUSTOMER, strict: true, peerAS: 65001,
			reason: api.PeerState_DISCONNECT_REASON_ROLE_MISMATCH, subcode: bgp.BGP_ERROR_SUB_ROLE_MISMATCH,
		},
		{
			name: "roles that do not match", role: oc.BGP_ROLE_CUSTOMER, peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_CUSTOMER},
			reason: api.PeerState_DISCONNECT_REASON_ROLE_MISMATCH, subcode: bgp.BGP_ERROR_SUB_ROLE_MISMATCH,
		},
		{
			name: "unknown peer AS that is internal", role: oc.BGP_ROLE_CUSTOMER, peerAS: roleTestLocalAS, unknown: true,
			reason: api.PeerState_DISCONNECT_REASON_BAD_PEER_AS, subcode: bgp.BGP_ERROR_SUB_BAD_PEER_AS,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s := newRoleTestServer(t)
			states := make(chan apiutil.PeerState, 64)
			require.NoError(t, s.WatchEvent(ctx, WatchEventMessageCallbacks{
				OnPeerUpdate: func(peer *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
					if peer.Type == apiutil.PEER_EVENT_STATE {
						states <- peer.Peer.State
					}
				},
			}, WatchPeer()))

			conf := &oc.Neighbor{Config: oc.NeighborConfig{
				NeighborAddress: netip.MustParseAddr("10.0.0.1"),
				PeerAs:          tt.peerAS,
				LocalRole:       tt.role,
				LocalRoleStrict: tt.strict,
			}}
			if tt.unknown {
				conf.Config.PeerAs = 0
			}
			p := connectRoleTestPeer(t, s, conf, tt.peerAS, tt.roles...)

			last := bgp.BGP_FSM_ESTABLISHED
			if tt.subcode != 0 {
				last = bgp.BGP_FSM_IDLE
			}
			state := apiutil.PeerState{SessionState: bgp.BGP_FSM_ACTIVE}
			for state.SessionState != last || state.DisconnectReason != tt.reason {
				select {
				case state = <-states:
					if tt.subcode != 0 {
						require.NotEqual(t, bgp.BGP_FSM_ESTABLISHED, state.SessionState)
					}
				case <-ctx.Done():
					t.Fatal("timeout")
				}
			}

			if tt.subcode == 0 {
				require.Nil(t, sentNotification(p.conn))
			} else {
				require.Eventually(t, func() bool { return sentNotification(p.conn) != nil }, 5*time.Second, 5*time.Millisecond)
				n := sentNotification(p.conn)
				assert.Equal(t, uint8(bgp.BGP_ERROR_OPEN_MESSAGE_ERROR), n.ErrorCode)
				assert.Equal(t, tt.subcode, n.ErrorSubcode)
			}

			msg, err := bgp.ParseBGPMessage(p.conn.GetSentMessages()[0])
			require.NoError(t, err)
			var sent []bgp.BGPRole
			for _, param := range msg.Body.(*bgp.BGPOpen).OptParams {
				for _, c := range param.(*bgp.OptionParameterCapability).Capability {
					if role, ok := c.(*bgp.CapRole); ok {
						sent = append(sent, role.CapValue)
					}
				}
			}
			if tt.role == "" {
				assert.Empty(t, sent)
			} else {
				assert.Equal(t, []bgp.BGPRole{bgp.BGP_ROLE_CUSTOMER}, sent)
			}
		})
	}
}

func TestLocalRoleAPIRoundTrip(t *testing.T) {
	roles := []oc.BgpRole{""}
	for role := range oc.BgpRoleToIntMap {
		roles = append(roles, role)
	}
	for _, role := range roles {
		for _, strict := range []bool{false, true} {
			n, err := newNeighborFromAPIStruct(oc.NewPeerFromConfigStruct(&oc.Neighbor{
				Config: oc.NeighborConfig{LocalRole: role, LocalRoleStrict: strict},
			}))
			require.NoError(t, err)
			assert.Equal(t, role, n.Config.LocalRole)
			assert.Equal(t, strict, n.Config.LocalRoleStrict)

			pg, err := newPeerGroupFromAPIStruct(oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{
				Config: oc.PeerGroupConfig{LocalRole: role, LocalRoleStrict: strict},
			}))
			require.NoError(t, err)
			assert.Equal(t, role, pg.Config.LocalRole)
			assert.Equal(t, strict, pg.Config.LocalRoleStrict)
		}
	}

	_, err := newNeighborFromAPIStruct(&api.Peer{Conf: &api.PeerConf{LocalRole: 6}})
	assert.Error(t, err)
	_, err = newPeerGroupFromAPIStruct(&api.PeerGroup{Conf: &api.PeerGroupConf{LocalRole: 6}})
	assert.Error(t, err)

	_, err = newNeighborFromAPIStruct(oc.NewPeerFromConfigStruct(&oc.Neighbor{Config: oc.NeighborConfig{LocalRole: "custmer"}}))
	assert.Error(t, err)
	_, err = newPeerGroupFromAPIStruct(oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{Config: oc.PeerGroupConfig{LocalRole: "custmer"}}))
	assert.Error(t, err)
}

// addRoleTestPeer establishes a session with an eBGP peer that sends no role.
func addRoleTestPeer(t *testing.T, s *BgpServer, n int, role oc.BgpRole, routeServerClient bool) *roleTestPeer {
	t.Helper()
	conf := &oc.Neighbor{Config: oc.NeighborConfig{
		NeighborAddress: netip.AddrFrom4([4]byte{10, 0, 0, byte(n)}),
		PeerAs:          roleTestLocalAS + uint32(n),
		LocalRole:       role,
	}}
	conf.RouteServer.Config.RouteServerClient = routeServerClient
	p := connectRoleTestPeer(t, s, conf, conf.Config.PeerAs)
	require.Eventually(t, func() bool { return p.peer.State() == bgp.BGP_FSM_ESTABLISHED }, 10*time.Second, 5*time.Millisecond)
	return p
}

// received returns the number of routes from the peer, and how many of them
// are accepted.
func (p *roleTestPeer) received(s *BgpServer) (all, accepted int) {
	p.t.Helper()
	families := []bgp.Family{bgp.RF_IPv4_UC}
	require.NoError(p.t, s.mgmtOperation(func() error {
		all, accepted = p.peer.adjRibIn.Count(families), p.peer.adjRibIn.Accepted(families)
		return nil
	}, true))
	return all, accepted
}

func (p *roleTestPeer) send(prefix string, otc uint32) {
	p.t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(p.t, err)
	nexthop, err := bgp.NewPathAttributeNextHop(p.peer.fsm.pConf.ReadOnly().State.NeighborAddress)
	require.NoError(p.t, err)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{p.as})}),
		nexthop,
	}
	if otc != 0 {
		attrs = append(attrs, bgp.NewPathAttributeOnlyToCustomer(otc))
	}
	p.conn.PushBgpMessage(bgp.NewBGPUpdateMessage(nil, attrs, []bgp.PathNLRI{{NLRI: nlri}}))
}

// routes returns the OTC value of every route the peer has, 0 for none.
func (p *roleTestPeer) routes() map[string]uint32 {
	p.t.Helper()
	return p.routesAfter(0)
}

// routesAfter is routes without the first n messages to the peer.
func (p *roleTestPeer) routesAfter(n int) map[string]uint32 {
	p.t.Helper()
	routes := make(map[string]uint32)
	for _, buf := range p.conn.GetSentMessages()[n:] {
		msg, err := bgp.ParseBGPMessage(buf)
		require.NoError(p.t, err)
		update, ok := msg.Body.(*bgp.BGPUpdate)
		if !ok {
			continue
		}
		for _, w := range update.WithdrawnRoutes {
			delete(routes, w.NLRI.String())
		}
		var otc uint32
		for _, a := range update.PathAttributes {
			if o, ok := a.(*bgp.PathAttributeOnlyToCustomer); ok {
				otc = o.Value
			}
		}
		for _, n := range update.NLRI {
			routes[n.NLRI.String()] = otc
		}
	}
	return routes
}

func addRoleTestLocalPath(t *testing.T, s *BgpServer, prefix string) {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	nexthop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: bgp.RF_IPv4_UC, Nlri: nlri,
		Attrs: []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nexthop},
	}}})
	require.NoError(t, err)
}

func TestOnlyToCustomerProcedures(t *testing.T) {
	const localPrefix, resetPrefix = "203.0.113.0/24", "203.0.114.0/24"
	roles := map[string]oc.BgpRole{
		"none": "", "provider": oc.BGP_ROLE_PROVIDER, "rs": oc.BGP_ROLE_RS,
		"rs-client": oc.BGP_ROLE_RS_CLIENT, "customer": oc.BGP_ROLE_CUSTOMER, "peer": oc.BGP_ROLE_PEER,
	}
	// What RFC 9234 Section 5 gives for a route received on a session with the
	// local role "from", without OTC, with the AS of the sender, or with
	// another AS. A column is the local role on the session it is sent on.
	// -: not sent, 0: no OTC, S: AS of the sender, X: the other AS, L: local AS
	table := `
		from       otc    none  provider  rs  rs-client  customer  peer
		none       0      0     L         L   0          0         L
		none       S      S     S         S   -          -         -
		none       X      X     X         X   -          -         -
		provider   0      0     L         L   0          0         L
		provider   S      -     -         -   -          -         -
		provider   X      -     -         -   -          -         -
		rs         0      0     L         L   0          0         L
		rs         S      -     -         -   -          -         -
		rs         X      -     -         -   -          -         -
		rs-client  0      S     S         S   -          -         -
		rs-client  S      S     S         S   -          -         -
		rs-client  X      X     X         X   -          -         -
		customer   0      S     S         S   -          -         -
		customer   S      S     S         S   -          -         -
		customer   X      X     X         X   -          -         -
		peer       0      S     S         S   -          -         -
		peer       S      S     S         S   -          -         -
		peer       X      -     -         -   -          -         -
	`
	const otherAS = 64999

	s := newRoleTestServer(t)
	lines := strings.Split(strings.TrimSpace(table), "\n")
	header := strings.Fields(lines[0])[2:]
	require.Len(t, header, len(roles))
	receivers := make(map[string]*roleTestPeer)
	for i, name := range header {
		receivers[name] = addRoleTestPeer(t, s, 100+i, roles[name], false)
	}
	senders := make(map[string]*roleTestPeer)
	for i, name := range header {
		senders[name] = addRoleTestPeer(t, s, 1+i, roles[name], false)
	}

	want := make(map[string]map[string]uint32)
	for name := range receivers {
		want[name] = map[string]uint32{localPrefix: 0}
	}
	for _, name := range []string{"provider", "rs", "peer"} {
		want[name][localPrefix] = roleTestLocalAS
	}
	sent := make(map[string]int)
	for i, line := range lines[1:] {
		cells := strings.Fields(line)
		from := senders[cells[0]]
		values := map[string]uint32{"0": 0, "S": from.as, "X": otherAS, "L": roleTestLocalAS}
		prefix := fmt.Sprintf("198.51.%d.0/24", i)
		from.send(prefix, values[cells[1]])
		sent[cells[0]]++
		for j, cell := range cells[2:] {
			if cell != "-" {
				want[header[j]][prefix] = values[cell]
			}
		}
	}
	require.Len(t, lines[1:], 3*len(roles))
	for name, n := range sent {
		require.Eventually(t, func() bool { all, _ := senders[name].received(s); return all == n }, 10*time.Second, 5*time.Millisecond)
	}
	// The local route is sent to every peer after all the others.
	addRoleTestLocalPath(t, s, localPrefix)

	check := func(t *testing.T, last string, sent map[string]int) {
		t.Helper()
		for name, p := range receivers {
			require.Eventually(t, func() bool { _, ok := p.routesAfter(sent[name])[last]; return ok }, 10*time.Second, 5*time.Millisecond)
			assert.Equal(t, want[name], p.routesAfter(sent[name]), "sent on a session with the local role %s", name)
		}
		for name, want := range map[string]int{"none": 3, "provider": 1, "rs": 1, "rs-client": 3, "customer": 3, "peer": 2} {
			_, accepted := senders[name].received(s)
			assert.Equal(t, want, accepted, "accepted with the local role %s", name)
		}
	}
	check(t, localPrefix, nil)

	t.Run("soft reset", func(t *testing.T) {
		sent := make(map[string]int)
		for name, p := range receivers {
			sent[name] = len(p.conn.GetSentMessages())
			want[name][resetPrefix] = want[name][localPrefix]
		}
		for _, peers := range []map[string]*roleTestPeer{senders, receivers} {
			for _, p := range peers {
				require.NoError(t, s.ResetPeer(context.Background(), &api.ResetPeerRequest{
					Address: p.peer.ID(), Soft: true, Direction: api.ResetPeerRequest_DIRECTION_BOTH,
				}))
			}
		}
		addRoleTestLocalPath(t, s, resetPrefix)
		check(t, resetPrefix, sent)
	})
}

func TestOnlyToCustomerRouteChange(t *testing.T) {
	s := newRoleTestServer(t)
	from := addRoleTestPeer(t, s, 1, oc.BGP_ROLE_PROVIDER, false)
	none := addRoleTestPeer(t, s, 2, "", false)
	customer := addRoleTestPeer(t, s, 3, oc.BGP_ROLE_CUSTOMER, false)
	to := addRoleTestPeer(t, s, 4, oc.BGP_ROLE_CUSTOMER, false)
	const leaked, marked = "198.51.100.0/24", "198.51.101.0/24"
	has := func(p *roleTestPeer, prefix string) func() bool {
		return func() bool { _, ok := p.routes()[prefix]; return ok }
	}
	hasNot := func(p *roleTestPeer, prefix string) func() bool {
		return func() bool { return !has(p, prefix)() }
	}
	eventually := func(f func() bool) {
		t.Helper()
		require.Eventually(t, f, 10*time.Second, 5*time.Millisecond)
	}

	from.send(leaked, 0)
	none.send(marked, 0)
	for _, p := range []*roleTestPeer{customer, to} {
		eventually(has(p, leaked))
		eventually(has(p, marked))
	}
	eventually(has(none, leaked))

	// The route becomes a leak, so it leaves the RIB.
	from.send(leaked, 64999)
	eventually(hasNot(none, leaked))
	eventually(hasNot(to, leaked))
	// The route stays in the RIB, but it may go only to customers now.
	none.send(marked, 64999)
	eventually(hasNot(to, marked))
	eventually(func() bool { return from.routes()[marked] == 64999 })

	// Both can be sent again.
	from.send(leaked, 0)
	none.send(marked, 0)
	eventually(has(to, leaked))
	eventually(has(to, marked))
}

func TestOnlyToCustomerRouteServer(t *testing.T) {
	s := newRoleTestServer(t)
	from := addRoleTestPeer(t, s, 1, oc.BGP_ROLE_RS, true)
	to := addRoleTestPeer(t, s, 2, oc.BGP_ROLE_RS, true)
	from.send("198.51.100.0/24", 64999)
	from.send("198.51.101.0/24", 0)
	require.Eventually(t, func() bool { _, ok := to.routes()["198.51.101.0/24"]; return ok }, 10*time.Second, 5*time.Millisecond)
	assert.Equal(t, map[string]uint32{"198.51.101.0/24": roleTestLocalAS}, to.routes())

	_, accepted := from.received(s)
	assert.Equal(t, 1, accepted)
}

// The AS of an unnumbered peer is known only from its OPEN.
func TestOnlyToCustomerUnknownPeerAS(t *testing.T) {
	s := newRoleTestServer(t)
	connect := func(n int, role oc.BgpRole) *roleTestPeer {
		p := connectRoleTestPeer(t, s, &oc.Neighbor{Config: oc.NeighborConfig{
			NeighborAddress: netip.AddrFrom4([4]byte{10, 0, 0, byte(n)}),
			LocalRole:       role,
		}}, roleTestLocalAS+uint32(n))
		require.Eventually(t, func() bool { return p.peer.State() == bgp.BGP_FSM_ESTABLISHED }, 10*time.Second, 5*time.Millisecond)
		return p
	}
	leaf1, leaf2 := connect(1, oc.BGP_ROLE_CUSTOMER), connect(2, oc.BGP_ROLE_CUSTOMER)
	customer := connect(3, oc.BGP_ROLE_PROVIDER)

	const prefix, localPrefix = "198.51.100.0/24", "203.0.113.0/24"
	leaf1.send(prefix, 0)
	require.Eventually(t, func() bool { _, ok := customer.routes()[prefix]; return ok }, 10*time.Second, 5*time.Millisecond)
	addRoleTestLocalPath(t, s, localPrefix)
	for _, p := range []*roleTestPeer{leaf2, customer} {
		require.Eventually(t, func() bool { _, ok := p.routes()[localPrefix]; return ok }, 10*time.Second, 5*time.Millisecond)
	}
	assert.Equal(t, map[string]uint32{localPrefix: 0}, leaf2.routes())
	assert.Equal(t, map[string]uint32{prefix: leaf1.as, localPrefix: roleTestLocalAS}, customer.routes())
}
