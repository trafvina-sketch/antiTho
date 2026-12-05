package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// UpstreamConfig defines where traffic for a profile route is forwarded.
type UpstreamConfig struct {
	Type       string `json:"type"`                  // http | https | socks5 | sinkhole
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	KillSwitch bool   `json:"kill_switch"`           // if true, block all traffic on error or manual trip
	Blocked    bool   `json:"blocked,omitempty"`     // manual kill-switch engaged
	TimeoutMs  int    `json:"timeout_ms,omitempty"`
}

type CreateRouteReq struct {
	ProfileID string         `json:"profile_id"`
	Upstream  UpstreamConfig `json:"upstream"`
}

type UpdateRouteReq struct {
	Upstream *UpstreamConfig `json:"upstream,omitempty"`
	Blocked  *bool           `json:"blocked,omitempty"`
}

type RouteInfo struct {
	ProfileID     string         `json:"profile_id"`
	ListenAddr    string         `json:"listen_addr"`
	ListenPort    int            `json:"listen_port"`
	UpstreamType  string         `json:"upstream_type"`
	UpstreamHost  string         `json:"upstream_host"`
	UpstreamPort  int            `json:"upstream_port"`
	KillSwitch    bool           `json:"kill_switch"`
	Blocked       bool           `json:"blocked"`
	ActiveConns   int64          `json:"active_conns"`
	BytesIn       int64          `json:"bytes_in"`
	BytesOut      int64          `json:"bytes_out"`
	ErrorCount    int64          `json:"error_count"`
	LastError     string         `json:"last_error,omitempty"`
	CreatedAt     string         `json:"created_at"`
}

type ProfileRoute struct {
	profileID  string
	listener   net.Listener
	listenPort int
	createdAt  time.Time

	mu        sync.RWMutex
	upstream  UpstreamConfig
	lastError string
	closed    bool

	activeConns atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
	errorCount  atomic.Int64
}

func (r *ProfileRoute) Info() RouteInfo {
	r.mu.RLock()
	up := r.upstream
	lastErr := r.lastError
	r.mu.RUnlock()
	return RouteInfo{
		ProfileID:    r.profileID,
		ListenAddr:   fmt.Sprintf("127.0.0.1:%d", r.listenPort),
		ListenPort:   r.listenPort,
		UpstreamType: up.Type,
		UpstreamHost: up.Host,
		UpstreamPort: up.Port,
		KillSwitch:   up.KillSwitch,
		Blocked:      up.Blocked,
		ActiveConns:  r.activeConns.Load(),
		BytesIn:      r.bytesIn.Load(),
		BytesOut:     r.bytesOut.Load(),
		ErrorCount:   r.errorCount.Load(),
		LastError:    lastErr,
		CreatedAt:    r.createdAt.UTC().Format(time.RFC3339),
	}
}

func (r *ProfileRoute) setErr(err error) {
	if err == nil {
		return
	}
	r.errorCount.Add(1)
	r.mu.Lock()
	r.lastError = err.Error()
	r.mu.Unlock()
}

func (r *ProfileRoute) Serve() {
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			r.mu.RLock()
			isClosed := r.closed
			r.mu.RUnlock()
			if isClosed {
				return
			}
			continue
		}
		go r.handleConn(conn)
	}
}

func (r *ProfileRoute) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.mu.Unlock()
	_ = r.listener.Close()
}

func (r *ProfileRoute) handleConn(client net.Conn) {
	r.activeConns.Add(1)
	defer func() {
		r.activeConns.Add(-1)
		_ = client.Close()
	}()

	r.mu.RLock()
	up := r.upstream
	r.mu.RUnlock()

	timeout := time.Duration(up.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	br := bufio.NewReaderSize(client, 32*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if up.Blocked || strings.EqualFold(up.Type, "sinkhole") {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAnti-Detect Kill-Switch Active\r\n")
		return
	}

	switch strings.ToLower(strings.TrimSpace(up.Type)) {
	case "socks5":
		r.handleViaSocks5(client, br, req, up, timeout)
	case "http", "https":
		r.handleViaHTTPProxy(client, br, req, up, timeout)
	default:
		r.setErr(fmt.Errorf("unsupported upstream type: %s", up.Type))
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nUnsupported proxy type\r\n")
	}
}

func (r *ProfileRoute) handleViaHTTPProxy(client net.Conn, br *bufio.Reader, req *http.Request, up UpstreamConfig, timeout time.Duration) {
	upAddr := net.JoinHostPort(up.Host, fmt.Sprintf("%d", up.Port))
	var upConn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if strings.EqualFold(up.Type, "https") {
		upConn, err = tls.DialWithDialer(dialer, "tcp", upAddr, &tls.Config{
			ServerName: up.Host,
			MinVersion: tls.VersionTLS12,
		})
	} else {
		upConn, err = dialer.Dial("tcp", upAddr)
	}
	if err != nil {
		r.setErr(err)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nUpstream unreachable (fail-closed)\r\n")
		return
	}
	defer upConn.Close()

	// Strip any incoming Proxy-Authorization and inject configured credentials
	req.Header.Del("Proxy-Authorization")
	if up.Username != "" || up.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(up.Username + ":" + up.Password))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if req.Method == http.MethodConnect {
		// Forward CONNECT request to upstream proxy
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("CONNECT %s HTTP/1.1\r\n", req.Host))
		sb.WriteString(fmt.Sprintf("Host: %s\r\n", req.Host))
		if auth := req.Header.Get("Proxy-Authorization"); auth != "" {
			sb.WriteString(fmt.Sprintf("Proxy-Authorization: %s\r\n", auth))
		}
		sb.WriteString("Proxy-Connection: keep-alive\r\n\r\n")

		_ = upConn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := io.WriteString(upConn, sb.String()); err != nil {
			r.setErr(err)
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		_ = upConn.SetWriteDeadline(time.Time{})

		upReader := bufio.NewReaderSize(upConn, 32*1024)
		_ = upConn.SetReadDeadline(time.Now().Add(timeout))
		resp, err := http.ReadResponse(upReader, req)
		_ = upConn.SetReadDeadline(time.Time{})
		if err != nil {
			r.setErr(err)
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		if resp.StatusCode != http.StatusOK {
			r.setErr(fmt.Errorf("upstream CONNECT rejected: %s", resp.Status))
			_ = resp.Write(client)
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		r.relay(client, br, upConn, upReader)
		return
	}

	// Plain HTTP proxy request
	req.Header.Del("Proxy-Connection")
	if err := req.WriteProxy(upConn); err != nil {
		r.setErr(err)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	upReader := bufio.NewReaderSize(upConn, 32*1024)
	r.relay(client, br, upConn, upReader)
}

// dialSocks5 opens a TCP tunnel through a SOCKS5 upstream (RFC1928 + RFC1929).
// Domain hostnames use ATYP=0x03 so DNS resolution stays strictly on the proxy server.
func dialSocks5(up UpstreamConfig, destHost string, destPort int, timeout time.Duration) (net.Conn, error) {
	upAddr := net.JoinHostPort(up.Host, fmt.Sprintf("%d", up.Port))
	conn, err := net.DialTimeout("tcp", upAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	hasAuth := up.Username != "" || up.Password != ""
	var greeting []byte
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		_ = conn.Close()
		return nil, err
	}
	choice := make([]byte, 2)
	if _, err := io.ReadFull(conn, choice); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if choice[0] != 0x05 || choice[1] == 0xFF {
		_ = conn.Close()
		return nil, errors.New("socks5: no acceptable auth method")
	}

	if choice[1] == 0x02 {
		if len(up.Username) > 255 || len(up.Password) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5: credentials too long")
		}
		authReq := make([]byte, 0, 3+len(up.Username)+len(up.Password))
		authReq = append(authReq, 0x01, byte(len(up.Username)))
		authReq = append(authReq, []byte(up.Username)...)
		authReq = append(authReq, byte(len(up.Password)))
		authReq = append(authReq, []byte(up.Password)...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, err
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, errors.New("socks5: authentication failed")
		}
	}

	// CONNECT request
	connectReq := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(destHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			connectReq = append(connectReq, 0x01)
			connectReq = append(connectReq, ip4...)
		} else {
			connectReq = append(connectReq, 0x04)
			connectReq = append(connectReq, ip.To16()...)
		}
	} else {
		if len(destHost) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5: destination host too long")
		}
		connectReq = append(connectReq, 0x03, byte(len(destHost)))
		connectReq = append(connectReq, []byte(destHost)...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(destPort))
	connectReq = append(connectReq, portBuf...)

	if _, err := conn.Write(connectReq); err != nil {
		_ = conn.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: connect failed rep=0x%02x", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		_, err = io.ReadFull(conn, make([]byte, 4+2))
	case 0x03:
		lbuf := make([]byte, 1)
		if _, err = io.ReadFull(conn, lbuf); err == nil {
			_, err = io.ReadFull(conn, make([]byte, int(lbuf[0])+2))
		}
	case 0x04:
		_, err = io.ReadFull(conn, make([]byte, 16+2))
	default:
		err = errors.New("socks5: invalid ATYP in response")
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func splitHostPortDefault(hostport string, defaultPort int) (string, int) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]"), defaultPort
	}
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	if port <= 0 {
		port = defaultPort
	}
	return host, port
}

func (r *ProfileRoute) handleViaSocks5(client net.Conn, br *bufio.Reader, req *http.Request, up UpstreamConfig, timeout time.Duration) {
	if req.Method == http.MethodConnect {
		host, port := splitHostPortDefault(req.Host, 443)
		upConn, err := dialSocks5(up, host, port, timeout)
		if err != nil {
			r.setErr(err)
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nSOCKS5 upstream failed\r\n")
			return
		}
		defer upConn.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		r.relay(client, br, upConn, bufio.NewReaderSize(upConn, 32*1024))
		return
	}

	targetHost := req.Host
	if targetHost == "" && req.URL != nil {
		targetHost = req.URL.Host
	}
	host, port := splitHostPortDefault(targetHost, 80)
	upConn, err := dialSocks5(up, host, port, timeout)
	if err != nil {
		r.setErr(err)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nSOCKS5 upstream failed\r\n")
		return
	}
	defer upConn.Close()

	// Rewrite proxy-style absolute URI to origin-form HTTP request
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if req.URL != nil {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	if err := req.Write(upConn); err != nil {
		r.setErr(err)
		return
	}
	r.relay(client, br, upConn, bufio.NewReaderSize(upConn, 32*1024))
}

func (r *ProfileRoute) relay(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, upReader *bufio.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, clientReader)
		r.bytesOut.Add(n)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upReader)
		r.bytesIn.Add(n)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
}

// Daemon manages all profile proxy routes in one lightweight process.
type Daemon struct {
	mu        sync.RWMutex
	routes    map[string]*ProfileRoute
	startedAt time.Time
	token     string
}

func NewDaemon(token string) *Daemon {
	return &Daemon{
		routes:    make(map[string]*ProfileRoute),
		startedAt: time.Now(),
		token:     token,
	}
}

func (d *Daemon) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if d.token != "" {
			got := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
			if got != d.token {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, req)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Daemon) handleHealth(w http.ResponseWriter, req *http.Request) {
	d.mu.RLock()
	count := len(d.routes)
	d.mu.RUnlock()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"uptime_sec":     int(time.Since(d.startedAt).Seconds()),
		"active_routes":  count,
		"goroutines":     runtime.NumGoroutine(),
		"alloc_mb":       float64(ms.Alloc) / (1024 * 1024),
		"sys_mb":         float64(ms.Sys) / (1024 * 1024),
		"supported_types": []string{"http", "https", "socks5", "sinkhole"},
	})
}

func (d *Daemon) handleRoutes(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodGet:
		d.mu.RLock()
		list := make([]RouteInfo, 0, len(d.routes))
		for _, rt := range d.routes {
			list = append(list, rt.Info())
		}
		d.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"routes": list})

	case http.MethodPost:
		var body CreateRouteReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		body.ProfileID = strings.TrimSpace(body.ProfileID)
		if body.ProfileID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile_id required"})
			return
		}
		if body.Upstream.Type == "" {
			body.Upstream.Type = "http"
		}
		if !strings.EqualFold(body.Upstream.Type, "sinkhole") && (body.Upstream.Host == "" || body.Upstream.Port <= 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upstream host and port required"})
			return
		}

		// Reuse existing listener if profile route already exists (hot update)
		d.mu.Lock()
		if existing, ok := d.routes[body.ProfileID]; ok {
			existing.mu.Lock()
			existing.upstream = body.Upstream
			existing.lastError = ""
			existing.mu.Unlock()
			info := existing.Info()
			d.mu.Unlock()
			writeJSON(w, http.StatusOK, info)
			return
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tcpAddr := ln.Addr().(*net.TCPAddr)
		rt := &ProfileRoute{
			profileID:  body.ProfileID,
			listener:   ln,
			listenPort: tcpAddr.Port,
			createdAt:  time.Now(),
			upstream:   body.Upstream,
		}
		d.routes[body.ProfileID] = rt
		d.mu.Unlock()

		go rt.Serve()
		writeJSON(w, http.StatusCreated, rt.Info())

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (d *Daemon) handleRouteByID(w http.ResponseWriter, req *http.Request) {
	pid := strings.TrimPrefix(req.URL.Path, "/routes/")
	pid = strings.TrimSpace(pid)
	if pid == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile_id required"})
		return
	}

	switch req.Method {
	case http.MethodGet:
		d.mu.RLock()
		rt, ok := d.routes[pid]
		d.mu.RUnlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found"})
			return
		}
		writeJSON(w, http.StatusOK, rt.Info())

	case http.MethodPatch:
		var body UpdateRouteReq
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		d.mu.RLock()
		rt, ok := d.routes[pid]
		d.mu.RUnlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found"})
			return
		}
		rt.mu.Lock()
		if body.Upstream != nil {
			rt.upstream = *body.Upstream
			rt.lastError = ""
		}
		if body.Blocked != nil {
			rt.upstream.Blocked = *body.Blocked
		}
		rt.mu.Unlock()
		writeJSON(w, http.StatusOK, rt.Info())

	case http.MethodDelete:
		d.mu.Lock()
		rt, ok := d.routes[pid]
		if ok {
			delete(d.routes, pid)
		}
		d.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found"})
			return
		}
		rt.Close()
		writeJSON(w, http.StatusOK, map[string]string{"deleted": pid})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

type ProxyCheckItem struct {
	ID       string         `json:"id"`
	Upstream UpstreamConfig `json:"upstream"`
	ProbeURL string         `json:"probe_url,omitempty"`
}

type ProxyCheckResult struct {
	ID        string `json:"id"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	EgressIP  string `json:"egress_ip,omitempty"`
	Error     string `json:"error,omitempty"`
}

func checkSingleProxy(item ProxyCheckItem) ProxyCheckResult {
	start := time.Now()
	probeURL := item.ProbeURL
	if probeURL == "" {
		probeURL = "https://api.ipify.org?format=json"
	}
	timeout := time.Duration(item.Upstream.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var transport *http.Transport
	ptype := strings.ToLower(strings.TrimSpace(item.Upstream.Type))
	if ptype == "socks5" {
		transport = &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port := splitHostPortDefault(addr, 443)
				return dialSocks5(item.Upstream, host, port, timeout)
			},
			DisableKeepAlives: true,
		}
	} else {
		scheme := "http"
		if ptype == "https" {
			scheme = "https"
		}
		u := &url.URL{
			Scheme: scheme,
			Host:   net.JoinHostPort(item.Upstream.Host, fmt.Sprintf("%d", item.Upstream.Port)),
		}
		if item.Upstream.Username != "" || item.Upstream.Password != "" {
			u.User = url.UserPassword(item.Upstream.Username, item.Upstream.Password)
		}
		transport = &http.Transport{
			Proxy:             http.ProxyURL(u),
			DisableKeepAlives: true,
		}
	}

	client := &http.Client{Transport: transport, Timeout: timeout}
	resp, err := client.Get(probeURL)
	if err != nil {
		return ProxyCheckResult{ID: item.ID, OK: false, LatencyMs: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	lat := time.Since(start).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProxyCheckResult{ID: item.ID, OK: false, LatencyMs: lat, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}

	egress := ""
	var parsed map[string]any
	if err := json.Unmarshal(bodyBytes, &parsed); err == nil {
		for _, k := range []string{"ip", "query", "origin"} {
			if v, ok := parsed[k].(string); ok && v != "" {
				egress = strings.TrimSpace(v)
				break
			}
		}
	}
	if egress == "" {
		txt := strings.TrimSpace(string(bodyBytes))
		if net.ParseIP(txt) != nil {
			egress = txt
		}
	}
	return ProxyCheckResult{ID: item.ID, OK: true, LatencyMs: lat, EgressIP: egress}
}

func (d *Daemon) handleCheckBatch(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var payload struct {
		Items []ProxyCheckItem `json:"items"`
	}
	if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	results := make([]ProxyCheckResult, len(payload.Items))
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for i, it := range payload.Items {
		wg.Add(1)
		go func(idx int, item ProxyCheckItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = checkSingleProxy(item)
		}(i, it)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (d *Daemon) CloseAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, rt := range d.routes {
		rt.Close()
		delete(d.routes, id)
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18421", "Control API listen address")
	token := flag.String("token", "", "Optional Bearer auth token for Control API")
	flag.Parse()

	daemon := NewDaemon(*token)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", daemon.authMiddleware(daemon.handleHealth))
	mux.HandleFunc("/routes", daemon.authMiddleware(daemon.handleRoutes))
	mux.HandleFunc("/routes/", daemon.authMiddleware(daemon.handleRouteByID))
	mux.HandleFunc("/check", daemon.authMiddleware(daemon.handleCheckBatch))

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("net-daemon listen failed: %v", err)
	}

	// Signal readiness on stdout for parent daemon
	fmt.Printf("READY %s\n", ln.Addr().String())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		daemon.CloseAll()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("net-daemon serve error: %v", err)
	}
}
