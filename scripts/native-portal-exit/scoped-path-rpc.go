// Read-only child of the scoped-path host observer. Build against cc-agent/go.mod.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	handler "github.com/xtls/xray-core/app/proxyman/command"
	router "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

type routeContext struct {
	InboundTag   string `json:"inboundTag"`
	Network      string `json:"network"`
	TargetPort   uint16 `json:"targetPort"`
	TargetIP     string `json:"targetIP,omitempty"`
	TargetDomain string `json:"targetDomain,omitempty"`
}
type route struct {
	Context     routeContext `json:"context"`
	OutboundTag string       `json:"outboundTag"`
}
type named struct {
	Tag    string `json:"tag"`
	Count  int    `json:"count"`
	Digest string `json:"sha256"`
}

func observe() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("arguments")
	}
	port, parseErr := strconv.ParseUint(os.Args[1], 10, 16)
	if parseErr != nil || port == 0 || os.Args[1] != strconv.FormatUint(port, 10) {
		return fmt.Errorf("port")
	}
	var request struct {
		Contexts []routeContext
		Tags     []string
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	if err != nil || len(raw) > 32768 {
		return fmt.Errorf("request length")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(request.Contexts) > 32 || len(request.Tags) > 16 {
		return fmt.Errorf("request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	address := "127.0.0.1:" + strconv.FormatUint(port, 10)
	var dialed atomic.Bool
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(4<<20), grpc.MaxCallSendMsgSize(4096)),
		grpc.WithContextDialer(func(ctx context.Context, actual string) (net.Conn, error) {
			if actual != address || !dialed.CompareAndSwap(false, true) {
				return nil, fmt.Errorf("unexpected dial")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		}))
	if err != nil {
		return fmt.Errorf("connection")
	}
	defer conn.Close()
	routes, users := make([]route, 0), make([]named, 0)
	routerClient := router.NewRoutingServiceClient(conn)
	listedRules, err := routerClient.ListRule(ctx, &router.ListRuleRequest{})
	if err != nil || listedRules == nil || len(listedRules.Rules) > 1024 {
		return fmt.Errorf("rule list")
	}
	orderedRules := make([][2]string, 0, len(listedRules.Rules))
	for _, rule := range listedRules.Rules {
		if rule == nil || rule.Tag == "" {
			return fmt.Errorf("rule reply")
		}
		orderedRules = append(orderedRules, [2]string{rule.RuleTag, rule.Tag})
	}
	for i, c := range request.Contexts {
		if c.Network != "tcp" || c.InboundTag == "" || c.TargetPort == 0 || (c.TargetIP == "") == (c.TargetDomain == "") {
			return fmt.Errorf("context %d", i)
		}
		msg := &router.RoutingContext{InboundTag: c.InboundTag, Network: xnet.Network_TCP, TargetPort: uint32(c.TargetPort), TargetDomain: c.TargetDomain}
		if c.TargetIP != "" {
			ip, err := netip.ParseAddr(c.TargetIP)
			if err != nil || !ip.Is4() {
				return fmt.Errorf("IP context %d", i)
			}
			msg.TargetIPs = [][]byte{ip.AsSlice()}
		}
		got, err := routerClient.TestRoute(ctx, &router.TestRouteRequest{RoutingContext: msg,
			FieldSelectors: []string{"inbound", "network", "ip_target", "port_target", "domain", "outbound"}, PublishResult: false})
		if err != nil || got == nil || got.OutboundTag == "" {
			return fmt.Errorf("route RPC %d", i)
		}
		msg.OutboundTag = got.OutboundTag
		if !proto.Equal(got, msg) {
			return fmt.Errorf("route reply %d", i)
		}
		routes = append(routes, route{c, got.OutboundTag})
	}
	handlerClient := handler.NewHandlerServiceClient(conn)
	listedOutbounds, err := handlerClient.ListOutbounds(ctx, &handler.ListOutboundsRequest{})
	if err != nil || listedOutbounds == nil || len(listedOutbounds.Outbounds) > 512 {
		return fmt.Errorf("outbound list")
	}
	configuredOutbounds := make([]string, 0, len(listedOutbounds.Outbounds))
	for _, handler := range listedOutbounds.Outbounds {
		if handler == nil || handler.Tag == "" {
			return fmt.Errorf("outbound reply")
		}
		configuredOutbounds = append(configuredOutbounds, handler.Tag)
	}
	sort.Strings(configuredOutbounds)
	for i, tag := range request.Tags {
		req := &handler.GetInboundUserRequest{Tag: tag}
		first, err := handlerClient.GetInboundUsersCount(ctx, req)
		if err != nil || first == nil || first.Count < 0 || first.Count > 10000 {
			return fmt.Errorf("user count %d", i)
		}
		listed, err := handlerClient.GetInboundUsers(ctx, req)
		if err != nil || listed == nil || int64(len(listed.Users)) != first.Count {
			return fmt.Errorf("user list %d", i)
		}
		sort.Slice(listed.Users, func(a, b int) bool { return listed.Users[a].GetEmail() < listed.Users[b].GetEmail() })
		rows := make([][4]any, 0, len(listed.Users))
		for _, user := range listed.Users {
			account := new(vless.Account)
			if user == nil || user.Email == "" || user.Account == nil || user.Account.Type != "xray.proxy.vless.Account" ||
				proto.Unmarshal(user.Account.Value, account) != nil {
				return fmt.Errorf("user decode %d", i)
			}
			rows = append(rows, [4]any{user.Email, account.Id, account.Flow, user.Level})
		}
		last, err := handlerClient.GetInboundUsersCount(ctx, req)
		if err != nil || last == nil || last.Count != first.Count {
			return fmt.Errorf("user count drift %d", i)
		}
		var raw bytes.Buffer
		encode := json.NewEncoder(&raw)
		encode.SetEscapeHTML(false)
		if encode.Encode(rows) != nil {
			return fmt.Errorf("users encode %d", i)
		}
		digest := sha256.Sum256(bytes.TrimSuffix(raw.Bytes(), []byte{'\n'}))
		users = append(users, named{tag, len(rows), hex.EncodeToString(digest[:])})
	}
	if ctx.Err() != nil {
		return fmt.Errorf("deadline")
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Routes              []route     `json:"routes"`
		Named               []named     `json:"named"`
		OrderedRules        [][2]string `json:"orderedRules"`
		ConfiguredOutbounds []string    `json:"configuredOutbounds"`
	}{routes, users, orderedRules, configuredOutbounds})
}

func main() {
	if err := observe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
