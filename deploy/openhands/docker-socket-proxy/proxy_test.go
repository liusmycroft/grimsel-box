package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockContainer struct {
	ID     string
	Name   string
	Image  string
	Labels map[string]string
}

type mockDockerDaemon struct {
	mu                 sync.Mutex
	createStatus       int
	nextCreateID       string
	autoUniqueCreateID bool
	createSeq          int
	lastCreateMethod   string
	lastCreatePath     string
	lastCreateQuery    string
	lastCreateBody     map[string]any
	lastCreateRawBytes []byte
	lastCreateHeaders  http.Header
	lastExecRawBytes   []byte
	lastVolumeCreate   map[string]any
	deletedContainers  []string
	lifecycleCalls     []string
	deletedVolumes     []string
	containers         map[string]mockContainer // keyed by ID and name
	images             map[string]map[string]any
	execs              map[string]string // execID -> containerID
	volumes            []string
}

func newMockDockerDaemon() *mockDockerDaemon {
	d := &mockDockerDaemon{
		createStatus: http.StatusCreated,
		nextCreateID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		containers:   make(map[string]mockContainer),
		images: map[string]map[string]any{
			"grimsel-box-openhands:local": {
				"Id":       "sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
				"RepoTags": []string{"grimsel-box-openhands:local"},
				"RepoDigests": []string{
					"registry.example.com/grimsel-box-openhands@sha256:aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
				},
			},
		},
		execs: map[string]string{
			"exec-oh-1":    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"exec-grimsel-1": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		volumes: []string{
			"openhands-workspace-oh-agent-server-abc123",
			"grimsel-data",
			"unrelated-service-data",
		},
	}
	d.addContainer(mockContainer{
		ID:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name:   "oh-agent-server-abc123",
		Image:  "grimsel-box-openhands:local",
		Labels: map[string]string{"sandbox_spec_id": "grimsel-box-openhands:local"},
	})
	d.addContainer(mockContainer{
		ID:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Name:   "grimsel-dbox-server-1",
		Image:  "grimsel-dbox-server:latest",
		Labels: map[string]string{"com.docker.compose.project": "grimsel"},
	})
	d.addContainer(mockContainer{
		ID:     "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		Name:   "grimsel-docker-proxy",
		Image:  "grimsel-docker-proxy:local",
		Labels: map[string]string{"sandbox_spec_id": "grimsel-box-openhands:local"}, // even if forged, self is protected
	})
	d.addContainer(mockContainer{
		ID:     "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		Name:   "forged-label-host-svc",
		Image:  "grimsel-box-openhands:local",
		Labels: map[string]string{"sandbox_spec_id": "grimsel-box-openhands:local"}, // forged label without prefix MUST NOT grant scope
	})
	return d
}

func (d *mockDockerDaemon) addContainer(c mockContainer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers[c.ID] = c
	d.containers[c.Name] = c
}

func (d *mockDockerDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	norm := stripAPIVersion(r.URL.Path)

	switch {
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && norm == "/_ping":
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("OK"))
		}
		return

	case r.Method == http.MethodGet && norm == "/version":
		writeJSON(w, http.StatusOK, map[string]any{"ApiVersion": "1.51", "Version": "28.0.0"})
		return

	case r.Method == http.MethodGet && norm == "/info":
		writeJSON(w, http.StatusOK, map[string]any{"ID": "mock-engine"})
		return

	case r.Method == http.MethodGet && norm == "/containers/json":
		d.mu.Lock()
		seen := make(map[string]struct{})
		var list []map[string]any
		for _, c := range d.containers {
			if _, dup := seen[c.ID]; dup {
				continue
			}
			seen[c.ID] = struct{}{}
			list = append(list, map[string]any{
				"Id":     c.ID,
				"Names":  []string{"/" + c.Name},
				"Image":  c.Image,
				"Labels": c.Labels,
				"State":  "running",
			})
		}
		d.mu.Unlock()
		writeJSON(w, http.StatusOK, list)
		return

	case r.Method == http.MethodPost && norm == "/containers/create":
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		d.mu.Lock()
		d.lastCreateMethod = r.Method
		d.lastCreatePath = r.URL.Path
		d.lastCreateQuery = r.URL.RawQuery
		d.lastCreateBody = parsed
		d.lastCreateRawBytes = raw
		d.lastCreateHeaders = r.Header.Clone()
		status := d.createStatus
		cid := d.nextCreateID
		if d.autoUniqueCreateID {
			d.createSeq++
			cid = fmt.Sprintf("%064x", d.createSeq)
		}
		if status == http.StatusCreated {
			if cname := r.URL.Query().Get("name"); cname != "" {
				img, _ := parsed["Image"].(string)
				c := mockContainer{ID: cid, Name: cname, Image: img}
				d.containers[cid] = c
				d.containers[cname] = c
			}
		}
		d.mu.Unlock()
		if status != http.StatusCreated {
			writeDockerError(w, status, "mock upstream create error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"Id":       cid,
			"Warnings": []string{},
		})
		return

	case r.Method == http.MethodPost && norm == "/images/create":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Pull complete"}`))
		return

	case r.Method == http.MethodGet && strings.HasPrefix(norm, "/images/") && strings.HasSuffix(norm, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(norm, "/images/"), "/json")
		d.mu.Lock()
		img, ok := d.images[ref]
		d.mu.Unlock()
		if !ok {
			writeDockerError(w, http.StatusNotFound, "no such image")
			return
		}
		writeJSON(w, http.StatusOK, img)
		return

	case strings.HasPrefix(norm, "/containers/"):
		parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
		id := parts[1]
		action := ""
		if len(parts) == 3 {
			action = parts[2]
		} else if len(parts) == 4 && parts[2] == "attach" && parts[3] == "ws" {
			action = "attach/ws"
		}
		d.mu.Lock()
		c, ok := d.containers[id]
		d.mu.Unlock()
		if !ok {
			writeDockerError(w, http.StatusNotFound, "no such container")
			return
		}
		if r.Method == http.MethodGet && action == "attach/ws" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("attach-ws-ok"))
			return
		}
		if r.Method == http.MethodPost && action == "attach" {
			if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
				hj, ok := w.(http.Hijacker)
				if !ok {
					writeDockerError(w, http.StatusInternalServerError, "hijack unsupported")
					return
				}
				conn, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nattach-stream-ok")
				_ = rw.Flush()
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("attach-ok"))
			return
		}
		if r.Method == http.MethodGet && action == "json" {
			writeJSON(w, http.StatusOK, map[string]any{
				"Id":   c.ID,
				"Name": "/" + c.Name,
				"Config": map[string]any{
					"Image":  c.Image,
					"Labels": c.Labels,
				},
			})
			return
		}
		if r.Method == http.MethodDelete && action == "" {
			d.mu.Lock()
			d.deletedContainers = append(d.deletedContainers, c.Name)
			d.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && action == "exec" {
			raw, _ := io.ReadAll(r.Body)
			d.mu.Lock()
			d.lastExecRawBytes = raw
			d.mu.Unlock()
			writeJSON(w, http.StatusCreated, map[string]any{"Id": "exec-oh-1"})
			return
		}
		d.mu.Lock()
		d.lifecycleCalls = append(d.lifecycleCalls, r.Method+" "+c.Name+"/"+action)
		d.mu.Unlock()
		if action == "logs" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("agent-server started\n"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case strings.HasPrefix(norm, "/exec/"):
		parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
		execID := parts[1]
		action := parts[2]
		d.mu.Lock()
		cid, ok := d.execs[execID]
		d.mu.Unlock()
		if !ok {
			writeDockerError(w, http.StatusNotFound, "no such exec")
			return
		}
		if r.Method == http.MethodGet && action == "json" {
			writeJSON(w, http.StatusOK, map[string]any{"ID": execID, "ContainerID": cid})
			return
		}
		if r.Method == http.MethodPost && action == "start" {
			if strings.EqualFold(r.Header.Get("Upgrade"), "tcp") {
				hj, ok := w.(http.Hijacker)
				if !ok {
					writeDockerError(w, http.StatusInternalServerError, "hijack unsupported")
					return
				}
				conn, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nexec-stream-ok")
				_ = rw.Flush()
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("exec-ok"))
			return
		}

	case norm == "/volumes" && r.Method == http.MethodGet:
		d.mu.Lock()
		vols := make([]map[string]any, 0, len(d.volumes))
		for _, v := range d.volumes {
			vols = append(vols, map[string]any{"Name": v})
		}
		d.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"Volumes": vols})
		return

	case norm == "/volumes/create" && r.Method == http.MethodPost:
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		d.mu.Lock()
		d.lastVolumeCreate = parsed
		d.mu.Unlock()
		name, _ := parsed["Name"].(string)
		writeJSON(w, http.StatusCreated, map[string]any{"Name": name, "Driver": "local"})
		return

	case strings.HasPrefix(norm, "/volumes/"):
		volName := strings.TrimPrefix(norm, "/volumes/")
		if r.Method == http.MethodDelete {
			d.mu.Lock()
			d.deletedVolumes = append(d.deletedVolumes, volName)
			d.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"Name": volName})
			return
		}
	}

	writeDockerError(w, http.StatusNotFound, "unhandled mock route: "+r.Method+" "+norm)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

type testHarness struct {
	daemon    *mockDockerDaemon
	proxySock string
	client    *http.Client
	logBuf    *lockedBuffer
}

type lockedBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newLockedBuffer() *lockedBuffer {
	return &lockedBuffer{notify: make(chan struct{}, 1)}
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.notify <- struct{}{}:
	default:
	}
	return n, err
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForLogContains(t *testing.T, buf *lockedBuffer, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		s := buf.String()
		if strings.Contains(s, substr) {
			return s
		}
		select {
		case <-buf.notify:
		case <-deadline.C:
			s = buf.String()
			if strings.Contains(s, substr) {
				return s
			}
			t.Fatalf("timed out waiting for log containing %q; got:\n%s", substr, s)
		}
	}
}

func startTestHarness(t *testing.T, modifyCfg func(*Config)) *testHarness {
	t.Helper()
	dir := t.TempDir()
	upstreamSock := filepath.Join(dir, "upstream.sock")
	proxySock := filepath.Join(dir, "proxy.sock")

	daemon := newMockDockerDaemon()
	upLn, err := net.Listen("unix", upstreamSock)
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	upSrv := &http.Server{Handler: daemon}
	go func() { _ = upSrv.Serve(upLn) }()

	cfg := Config{
		UpstreamSock:                upstreamSock,
		ListenSock:                  proxySock,
		ListenSockMode:              0o660,
		ListenSockGID:               -1,
		TargetImages:                []string{"grimsel-box-openhands:local"},
		TargetLabelKey:              "sandbox_spec_id",
		TargetContainerPrefix:       "oh-agent-server-",
		AllowedVolumePrefix:         "openhands-workspace-",
		InjectSecurityOpt:           []string{"seccomp=unconfined", "apparmor=unconfined"},
		InjectUnconfinedSystempaths: true,
		InjectStateTmpfs: []TmpfsSpec{
			{Path: "/tmp/grimsel-box-state", Options: "rw,mode=1777,exec"},
			{Path: "/tmp/grimsel-agent-home", Options: "rw,mode=1777"},
		},
		ScopedContainerAccess: true,
		SelfContainerName:     "grimsel-docker-proxy",
	}
	if modifyCfg != nil {
		modifyCfg(&cfg)
	}

	logBuf := newLockedBuffer()
	logger := log.New(logBuf, "", 0)
	proxy := NewDockerProxy(cfg, logger)

	pxLn, err := listenUnixSocket(cfg.ListenSock, cfg.ListenSockMode, cfg.ListenSockGID)
	if err != nil {
		_ = upSrv.Close()
		t.Fatalf("listen proxy: %v", err)
	}
	pxSrv := &http.Server{Handler: proxy}
	go func() { _ = pxSrv.Serve(pxLn) }()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", proxySock)
			},
		},
		Timeout: 5 * time.Second,
	}

	h := &testHarness{
		daemon:    daemon,
		proxySock: proxySock,
		client:    client,
		logBuf:    logBuf,
	}
	t.Cleanup(func() {
		_ = pxSrv.Close()
		proxy.Close()
		_ = upSrv.Close()
	})
	return h
}

func TestMatchingGrimselContainerCreateInjectsRequiredFieldsAndPreservesOriginals(t *testing.T) {
	h := startTestHarness(t, nil)

	createPayload := map[string]any{
		"Image": "grimsel-box-openhands:local",
		"Env": []string{
			"GRIMSEL_SCOPED_TOKEN=grs_super_secret_token_99999",
			"SESSION_API_KEY=oh_session_secret_88888",
			"ANTHROPIC_API_KEY=anthropic-test-secret-77777",
			"GRIMSEL_GROUP_ID=openhands",
		},
		"Labels": map[string]any{
			"sandbox_spec_id": "grimsel-box-openhands:local",
			"custom":          "keep-me",
		},
		"ExposedPorts": map[string]any{
			"8000/tcp": map[string]any{},
		},
		"HostConfig": map[string]any{
			"Init":        true,
			"NetworkMode": "default",
			"Binds":       []string{"/var/tmp/repo:/workspace:rw"},
			"PortBindings": map[string]any{
				"8000/tcp": []map[string]any{{"HostPort": "45123"}},
			},
			"ExtraHosts": []string{"host.docker.internal:host-gateway"},
			"Tmpfs": map[string]any{
				"/tmp/custom-cache": "rw,size=64m",
			},
		},
	}
	bodyBytes, _ := json.Marshal(createPayload)

	req, err := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-test01", bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("create request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d (%s)", resp.StatusCode, string(b))
	}

	h.daemon.mu.Lock()
	got := h.daemon.lastCreateBody
	gotRaw := h.daemon.lastCreateRawBytes
	h.daemon.mu.Unlock()

	if got == nil {
		t.Fatal("upstream did not receive create payload")
	}
	hc, ok := got["HostConfig"].(map[string]any)
	if !ok {
		t.Fatalf("missing HostConfig: %#v", got)
	}

	// Verify SecurityOpt contains seccomp=unconfined and apparmor=unconfined, and NEVER systempaths=unconfined.
	secOpts := anySliceToStrings(t, hc["SecurityOpt"])
	if !slices.Contains(secOpts, "seccomp=unconfined") || !slices.Contains(secOpts, "apparmor=unconfined") {
		t.Fatalf("unexpected SecurityOpt: %v", secOpts)
	}
	for _, opt := range secOpts {
		if strings.Contains(strings.ToLower(opt), "systempaths") {
			t.Fatalf("SecurityOpt must NEVER contain systempaths=unconfined, got %v", secOpts)
		}
	}

	// Verify MaskedPaths and ReadonlyPaths are explicitly empty JSON arrays [] (not null/missing).
	if !bytes.Contains(gotRaw, []byte(`"MaskedPaths":[]`)) {
		t.Fatalf("expected MaskedPaths:[] in JSON body, got: %s", string(gotRaw))
	}
	if !bytes.Contains(gotRaw, []byte(`"ReadonlyPaths":[]`)) {
		t.Fatalf("expected ReadonlyPaths:[] in JSON body, got: %s", string(gotRaw))
	}

	// Verify Tmpfs injects state & agent-home while preserving existing entries.
	tmpfs, ok := hc["Tmpfs"].(map[string]any)
	if !ok {
		t.Fatalf("missing Tmpfs: %#v", hc)
	}
	if tmpfs["/tmp/grimsel-box-state"] != "rw,mode=1777,exec" {
		t.Fatalf("missing /tmp/grimsel-box-state tmpfs: %#v", tmpfs)
	}
	if tmpfs["/tmp/grimsel-agent-home"] != "rw,mode=1777" {
		t.Fatalf("missing /tmp/grimsel-agent-home tmpfs: %#v", tmpfs)
	}
	if tmpfs["/tmp/custom-cache"] != "rw,size=64m" {
		t.Fatalf("existing Tmpfs entry was lost: %#v", tmpfs)
	}

	// Verify Env, Ports, Labels, Init are preserved intact.
	if hc["Init"] != true {
		t.Fatalf("Init was not preserved: %#v", hc["Init"])
	}
	envSlice := anySliceToStrings(t, got["Env"])
	if !slices.Contains(envSlice, "GRIMSEL_GROUP_ID=openhands") || !slices.Contains(envSlice, "SESSION_API_KEY=oh_session_secret_88888") {
		t.Fatalf("Env was not preserved: %v", envSlice)
	}
	labels := got["Labels"].(map[string]any)
	if labels["custom"] != "keep-me" || labels["sandbox_spec_id"] != "grimsel-box-openhands:local" {
		t.Fatalf("Labels were not preserved: %#v", labels)
	}
	if _, ok := got["ExposedPorts"].(map[string]any)["8000/tcp"]; !ok {
		t.Fatalf("ExposedPorts were not preserved: %#v", got["ExposedPorts"])
	}

	// Wait deterministically for the post-response audit log line.
	logs := waitForLogContains(t, h.logBuf, "status=201", 2*time.Second)
	for _, secret := range []string{"grs_super_secret_token_99999", "oh_session_secret_88888", "anthropic-test-secret-77777"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("SECRET LEAKED IN PROXY LOGS: found %q in %q", secret, logs)
		}
	}
	if !strings.Contains(logs, "action=create") || !strings.Contains(logs, "matched=true") {
		t.Fatalf("expected structured audit log line, got: %q", logs)
	}
}

func TestMatchedByResolvedImageIDAndChunkedTransferEncoding(t *testing.T) {
	h := startTestHarness(t, nil)

	createPayload := map[string]any{
		// Resolved SHA256 image ID instead of tag string
		"Image": "sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
		"Labels": map[string]any{
			"sandbox_spec_id": "grimsel-box-openhands:local",
		},
		"HostConfig": map[string]any{
			"Init": true,
		},
	}
	bodyBytes, _ := json.Marshal(createPayload)

	// Force chunked request by streaming through io.Pipe with ContentLength = -1.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(bodyBytes[:len(bodyBytes)/2])
		_, _ = pw.Write(bodyBytes[len(bodyBytes)/2:])
		_ = pw.Close()
	}()

	req, err := http.NewRequest(http.MethodPost, "http://docker/containers/create?name=oh-agent-server-chunked", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("chunked create failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 201, got %d (%s)", resp.StatusCode, string(b))
	}

	h.daemon.mu.Lock()
	got := h.daemon.lastCreateBody
	gotHdr := h.daemon.lastCreateHeaders
	h.daemon.mu.Unlock()

	if gotHdr.Get("Transfer-Encoding") != "" {
		t.Fatalf("expected Transfer-Encoding stripped after mutation, got %q", gotHdr.Get("Transfer-Encoding"))
	}
	if gotHdr.Get("Content-Length") == "" {
		t.Fatalf("expected accurate Content-Length header")
	}

	hc := got["HostConfig"].(map[string]any)
	secOpts := anySliceToStrings(t, hc["SecurityOpt"])
	if len(secOpts) != 2 || !slices.Contains(secOpts, "seccomp=unconfined") || !slices.Contains(secOpts, "apparmor=unconfined") {
		t.Fatalf("unexpected SecurityOpt after injection: %v", secOpts)
	}
}

func TestNonGrimselContainersPassThroughWithoutInjection(t *testing.T) {
	cases := []struct {
		name         string
		scoped       bool
		queryName    string
		image        string
		labels       map[string]any
		expectStatus int
	}{
		{
			name:         "non-grimsel image with matching prefix passes through without injection",
			scoped:       true,
			queryName:    "oh-agent-server-stock01",
			image:        "ghcr.io/openhands/agent-server:latest-python",
			labels:       map[string]any{"sandbox_spec_id": "ghcr.io/openhands/agent-server:latest-python"},
			expectStatus: http.StatusCreated,
		},
		{
			name:         "grimsel image and prefix but missing sandbox_spec_id label passes through without injection",
			scoped:       true,
			queryName:    "oh-agent-server-nolabel",
			image:        "grimsel-box-openhands:local",
			labels:       map[string]any{},
			expectStatus: http.StatusCreated,
		},
		{
			name:         "wrong container name prefix rejected under scoped mode",
			scoped:       true,
			queryName:    "unrelated-container-01",
			image:        "grimsel-box-openhands:local",
			labels:       map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
			expectStatus: http.StatusForbidden,
		},
		{
			name:         "missing container name rejected under scoped mode",
			scoped:       true,
			queryName:    "",
			image:        "grimsel-box-openhands:local",
			labels:       map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
			expectStatus: http.StatusForbidden,
		},
		{
			name:         "wrong container name prefix passes through without injection when unscoped",
			scoped:       false,
			queryName:    "unrelated-container-01",
			image:        "grimsel-box-openhands:local",
			labels:       map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
			expectStatus: http.StatusCreated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startTestHarness(t, func(cfg *Config) {
				cfg.ScopedContainerAccess = tc.scoped
			})
			payload := map[string]any{
				"Image":      tc.image,
				"Labels":     tc.labels,
				"HostConfig": map[string]any{"Init": true},
			}
			bodyBytes, _ := json.Marshal(payload)

			targetURL := "http://docker/v1.51/containers/create"
			if tc.queryName != "" {
				targetURL += "?name=" + tc.queryName
			}
			req, _ := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.expectStatus {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected %d, got %d (%s)", tc.expectStatus, resp.StatusCode, string(b))
			}

			h.daemon.mu.Lock()
			got := h.daemon.lastCreateBody
			h.daemon.mu.Unlock()
			if tc.expectStatus != http.StatusCreated {
				if got != nil {
					t.Fatalf("rejected container create must NOT reach upstream")
				}
				return
			}
			hc := got["HostConfig"].(map[string]any)
			for _, field := range []string{"SecurityOpt", "MaskedPaths", "ReadonlyPaths", "Tmpfs"} {
				if _, exists := hc[field]; exists {
					t.Fatalf("non-matched container must NOT receive injected %s, got HostConfig=%#v", field, hc)
				}
			}
		})
	}
}

func TestCaseInsensitiveAndDuplicateKeyJSONBypassRejected(t *testing.T) {
	createCases := []struct {
		name       string
		rawJSON    string
		wantStatus int
	}{
		{
			name:       "lowercase hostConfig privileged true",
			rawJSON:    `{"image":"grimsel-box-openhands:local","hostConfig":{"privileged":true}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "UPPERCASE HOSTCONFIG capAdd SYS_ADMIN",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HOSTCONFIG":{"capAdd":["SYS_ADMIN"]}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "lowercase hostConfig binds docker.sock",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","hostConfig":{"binds":["/var/run/docker.sock:/var/run/docker.sock"]}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "lowercase hostConfig mounts docker.sock",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","hostConfig":{"mounts":[{"type":"bind","source":"/var/run/docker.sock","target":"/sock"}]}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Unicode long-s fold Ho\\u017ftConfig privileged true",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","Ho\u017ftConfig":{"privileged":true}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "Unicode Kelvin fold networ\\u212aMode host",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HostConfig":{"networ\u212aMode":"host"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "duplicate case-colliding Privileged keys",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HostConfig":{"Privileged":false,"privileged":true}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "duplicate case-colliding HostConfig keys",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HostConfig":{"Init":true},"hostConfig":{"Privileged":true}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "duplicate exact keys in nested object",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HostConfig":{"Privileged":false,"Privileged":true}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unicode-escaped duplicate key",
			rawJSON:    `{"Image":"grimsel-box-openhands:local","HostConfig":{"Privileged":false,"\u0070rivileged":true}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "trailing garbage JSON",
			rawJSON:    `{"Image":"grimsel-box-openhands:local"}{"HostConfig":{"Privileged":true}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "non-object root JSON array",
			rawJSON:    `[{"Image":"grimsel-box-openhands:local"}]`,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range createCases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			h := startTestHarness(t, nil)
			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-jsoncheck", strings.NewReader(tc.rawJSON))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected %d, got %d (%s)", tc.wantStatus, resp.StatusCode, string(b))
			}
			h.daemon.mu.Lock()
			forwarded := h.daemon.lastCreateBody != nil
			h.daemon.mu.Unlock()
			if forwarded {
				t.Fatalf("case-folding/duplicate-key bypass payload %q must NOT reach upstream", tc.name)
			}
		})
	}

	// Verify lowercase safe payload is canonicalized before forwarding.
	t.Run("create/canonicalizes lowercase keys on valid matched container", func(t *testing.T) {
		h := startTestHarness(t, nil)
		raw := `{"image":"grimsel-box-openhands:local","labels":{"sandbox_spec_id":"grimsel-box-openhands:local"},"hostConfig":{"init":true}}`
		req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-canon", strings.NewReader(raw))
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 201, got %d (%s)", resp.StatusCode, string(b))
		}
		h.daemon.mu.Lock()
		got := h.daemon.lastCreateBody
		h.daemon.mu.Unlock()
		if _, ok := got["Image"]; !ok {
			t.Fatalf("expected canonicalized Image key, got %#v", got)
		}
		if _, ok := got["image"]; ok {
			t.Fatalf("lowercase image key should have been canonicalized, got %#v", got)
		}
		hc, ok := got["HostConfig"].(map[string]any)
		if !ok || hc["SecurityOpt"] == nil {
			t.Fatalf("expected canonicalized HostConfig with injected SecurityOpt, got %#v", got)
		}
	})

	// Exec create strict JSON checks: lowercase privileged, duplicate keys, malformed JSON.
	execCases := []struct {
		name       string
		rawJSON    string
		wantStatus int
	}{
		{
			name:       "lowercase privileged true",
			rawJSON:    `{"cmd":["id"],"privileged":true}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "mixed-case PrIvIlEgEd true",
			rawJSON:    `{"Cmd":["id"],"PrIvIlEgEd":true}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "duplicate case-colliding privileged keys",
			rawJSON:    `{"Cmd":["id"],"Privileged":false,"privileged":true}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "malformed JSON rejected with 400 (never silently forwarded)",
			rawJSON:    `{"Cmd":["id"], "Privileged": true`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "non-boolean Privileged rejected with 400",
			rawJSON:    `{"Cmd":["id"],"Privileged":"true"}`,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range execCases {
		t.Run("exec/"+tc.name, func(t *testing.T) {
			h := startTestHarness(t, nil)
			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/oh-agent-server-abc123/exec", strings.NewReader(tc.rawJSON))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected %d, got %d (%s)", tc.wantStatus, resp.StatusCode, string(b))
			}
			h.daemon.mu.Lock()
			forwarded := len(h.daemon.lastExecRawBytes) > 0
			h.daemon.mu.Unlock()
			if forwarded {
				t.Fatalf("exec bypass payload %q must NOT reach upstream", tc.name)
			}
		})
	}
}

func TestSecurityGuardrailsRejectDangerousContainerCreates(t *testing.T) {
	cases := []struct {
		name       string
		hostConfig map[string]any
	}{
		{
			name:       "privileged true",
			hostConfig: map[string]any{"Privileged": true},
		},
		{
			name:       "bind mount host docker.sock",
			hostConfig: map[string]any{"Binds": []string{"/var/run/docker.sock:/var/run/docker.sock"}},
		},
		{
			name:       "bind mount proxy socket dir",
			hostConfig: map[string]any{"Binds": []string{"/run/grimsel-docker-proxy:/run/proxy"}},
		},
		{
			name: "Mounts API docker.sock",
			hostConfig: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": "/var/run/docker.sock", "Target": "/tmp/sock"},
				},
			},
		},
		{
			name: "Mounts API volume DriverConfig host bind escape",
			hostConfig: map[string]any{
				"Mounts": []map[string]any{
					{
						"Type":   "volume",
						"Target": "/mnt",
						"VolumeOptions": map[string]any{
							"DriverConfig": map[string]any{
								"Name":    "local",
								"Options": map[string]any{"o": "bind", "device": "/var/run"},
							},
						},
					},
				},
			},
		},
		{
			name:       "bind mount /var/run parent dir",
			hostConfig: map[string]any{"Binds": []string{"/var/run:/host-run"}},
		},
		{
			name:       "bind mount /etc",
			hostConfig: map[string]any{"Binds": []string{"/etc:/host-etc:ro"}},
		},
		{
			name:       "bind mount /etc/docker",
			hostConfig: map[string]any{"Binds": []string{"/etc/docker/daemon.json:/tmp/d.json"}},
		},
		{
			name:       "bind mount /proc",
			hostConfig: map[string]any{"Binds": []string{"/proc:/host-proc"}},
		},
		{
			name:       "bind mount /sys",
			hostConfig: map[string]any{"Binds": []string{"/sys:/host-sys"}},
		},
		{
			name:       "bind mount /root",
			hostConfig: map[string]any{"Binds": []string{"/root/.ssh:/tmp/ssh"}},
		},
		{
			name:       "bind mount /dev",
			hostConfig: map[string]any{"Binds": []string{"/dev:/host-dev"}},
		},
		{
			name:       "bind mount /boot",
			hostConfig: map[string]any{"Binds": []string{"/boot:/host-boot"}},
		},
		{
			name:       "bind mount /var/lib/docker",
			hostConfig: map[string]any{"Binds": []string{"/var/lib/docker/overlay2:/mnt"}},
		},
		{
			name:       "bind mount /usr",
			hostConfig: map[string]any{"Binds": []string{"/usr:/host-usr"}},
		},
		{
			name:       "bind mount /lib",
			hostConfig: map[string]any{"Binds": []string{"/lib:/host-lib"}},
		},
		{
			name:       "bind mount /lib64",
			hostConfig: map[string]any{"Binds": []string{"/lib64:/host-lib64"}},
		},
		{
			name:       "bind mount /sbin",
			hostConfig: map[string]any{"Binds": []string{"/sbin:/host-sbin"}},
		},
		{
			name:       "bind mount /bin",
			hostConfig: map[string]any{"Binds": []string{"/bin:/host-bin"}},
		},
		{
			name:       "CapAdd SYS_ADMIN",
			hostConfig: map[string]any{"CapAdd": []string{"SYS_ADMIN"}},
		},
		{
			name:       "CapAdd CAP_NET_ADMIN",
			hostConfig: map[string]any{"CapAdd": []string{"CAP_NET_ADMIN"}},
		},
		{
			name:       "CapAdd ALL",
			hostConfig: map[string]any{"CapAdd": []string{"ALL"}},
		},
		{
			name:       "Devices /dev/sda",
			hostConfig: map[string]any{"Devices": []map[string]any{{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda", "CgroupPermissions": "rwm"}}},
		},
		{
			name:       "Devices /dev/kvm rejected by default",
			hostConfig: map[string]any{"Devices": []map[string]any{{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}}},
		},
		{
			name:       "DeviceCgroupRules",
			hostConfig: map[string]any{"DeviceCgroupRules": []string{"c 1:3 rwm"}},
		},
		{
			name:       "GroupAdd root/docker",
			hostConfig: map[string]any{"GroupAdd": []string{"0"}},
		},
		{
			name:       "NetworkMode host rejected by default",
			hostConfig: map[string]any{"NetworkMode": "host"},
		},
		{
			name:       "NetworkMode container sharing",
			hostConfig: map[string]any{"NetworkMode": "container:grimsel-dbox-server-1"},
		},
		{
			name:       "PidMode host",
			hostConfig: map[string]any{"PidMode": "host"},
		},
		{
			name:       "IpcMode host",
			hostConfig: map[string]any{"IpcMode": "host"},
		},
		{
			name:       "UTSMode host",
			hostConfig: map[string]any{"UTSMode": "host"},
		},
		{
			name:       "UsernsMode host",
			hostConfig: map[string]any{"UsernsMode": "host"},
		},
		{
			name:       "CgroupnsMode host",
			hostConfig: map[string]any{"CgroupnsMode": "host"},
		},
		{
			name:       "caller-supplied SecurityOpt",
			hostConfig: map[string]any{"SecurityOpt": []string{"seccomp=unconfined"}},
		},
		{
			name:       "caller-supplied empty MaskedPaths unmasks procfs",
			hostConfig: map[string]any{"MaskedPaths": []string{}},
		},
		{
			name:       "caller-supplied non-empty MaskedPaths overrides defaults",
			hostConfig: map[string]any{"MaskedPaths": []string{"/proc/kcore"}},
		},
		{
			name:       "caller-supplied empty ReadonlyPaths makes procfs writable",
			hostConfig: map[string]any{"ReadonlyPaths": []string{}},
		},
		{
			name:       "VolumesFrom",
			hostConfig: map[string]any{"VolumesFrom": []string{"grimsel-docker-proxy"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startTestHarness(t, nil)
			payload := map[string]any{
				"Image":      "grimsel-box-openhands:local",
				"Labels":     map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
				"HostConfig": tc.hostConfig,
			}
			bodyBytes, _ := json.Marshal(payload)

			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-evil", bytes.NewReader(bodyBytes))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected 403 Forbidden for %s, got %d (%s)", tc.name, resp.StatusCode, string(b))
			}

			h.daemon.mu.Lock()
			forwarded := h.daemon.lastCreateBody != nil
			h.daemon.mu.Unlock()
			if forwarded {
				t.Fatalf("dangerous container create %q must NOT be forwarded to upstream", tc.name)
			}
		})
	}

	// Duplicate ?name= query parameter rejected with 403.
	t.Run("duplicate name query parameter rejected", func(t *testing.T) {
		h := startTestHarness(t, nil)
		bodyBytes, _ := json.Marshal(map[string]any{
			"Image":  "grimsel-box-openhands:local",
			"Labels": map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
		})
		req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-ok&name=evil-name", bytes.NewReader(bodyBytes))
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for duplicate ?name=, got %d", resp.StatusCode)
		}
	})

	// Optional ALLOW_KVM_DEVICE=true allows ONLY /dev/kvm and still rejects other devices.
	t.Run("ALLOW_KVM_DEVICE allows only /dev/kvm", func(t *testing.T) {
		h := startTestHarness(t, func(cfg *Config) {
			cfg.AllowKVMDevice = true
		})
		kvmPayload, _ := json.Marshal(map[string]any{
			"Image":  "grimsel-box-openhands:local",
			"Labels": map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
			"HostConfig": map[string]any{
				"Devices": []map[string]any{{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-kvm", bytes.NewReader(kvmPayload))
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for /dev/kvm when ALLOW_KVM_DEVICE=true, got %d", resp.StatusCode)
		}

		sdaPayload, _ := json.Marshal(map[string]any{
			"Image":  "grimsel-box-openhands:local",
			"Labels": map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
			"HostConfig": map[string]any{
				"Devices": []map[string]any{{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda", "CgroupPermissions": "rwm"}},
			},
		})
		req2, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-sda", bytes.NewReader(sdaPayload))
		resp2, err := h.client.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for /dev/sda even when ALLOW_KVM_DEVICE=true, got %d", resp2.StatusCode)
		}
	})
}

func TestVolumeCreateGuardrails(t *testing.T) {
	cases := []struct {
		name       string
		rawJSON    string
		wantStatus int
	}{
		{
			name:       "valid local prefixed volume",
			rawJSON:    `{"Name":"openhands-workspace-test1","Driver":"local"}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "valid default driver prefixed volume with lowercase name",
			rawJSON:    `{"name":"openhands-workspace-test2"}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "host bind mount via DriverOpts rejected",
			rawJSON:    `{"Name":"openhands-workspace-evil","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/var/run"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "lowercase driverOpts host bind mount rejected",
			rawJSON:    `{"name":"openhands-workspace-evil2","driverOpts":{"o":"bind","device":"/etc"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "non-local driver rejected",
			rawJSON:    `{"Name":"openhands-workspace-nfs","Driver":"nfs"}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "non-prefix volume name rejected",
			rawJSON:    `{"Name":"grimsel-hijack","Driver":"local"}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "duplicate case-colliding volume keys rejected with 400",
			rawJSON:    `{"Name":"openhands-workspace-ok","name":"other-vol"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "malformed JSON rejected with 400",
			rawJSON:    `{"Name":"openhands-workspace-ok"`,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startTestHarness(t, nil)
			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/volumes/create", strings.NewReader(tc.rawJSON))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected %d, got %d (%s)", tc.wantStatus, resp.StatusCode, string(b))
			}
			h.daemon.mu.Lock()
			got := h.daemon.lastVolumeCreate
			h.daemon.mu.Unlock()
			if tc.wantStatus != http.StatusCreated && got != nil {
				t.Fatalf("rejected volume create must NOT reach upstream")
			}
		})
	}
}

func TestScopedContainerAndVolumeAccessControl(t *testing.T) {
	h := startTestHarness(t, nil)

	// 1. Metadata endpoints succeed.
	for _, ep := range []string{"/_ping", "/v1.51/version", "/v1.51/info", "/v1.51/images/grimsel-box-openhands:local/json"} {
		resp, err := h.client.Get("http://docker" + ep)
		if err != nil {
			t.Fatalf("GET %s failed: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, resp.StatusCode)
		}
	}

	// 2. GET /containers/json filters out unrelated containers, self, AND forged-label non-prefix containers.
	resp, err := h.client.Get("http://docker/v1.51/containers/json?all=1")
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if len(list) != 1 {
		t.Fatalf("expected only 1 scoped container in /containers/json, got %d: %#v", len(list), list)
	}

	// 3. Destructive and inspect calls on unrelated, self, and forged-label containers are rejected with 403.
	deniedReqs := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/v1.51/containers/grimsel-dbox-server-1"},
		{http.MethodDelete, "/v1.51/containers/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{http.MethodPost, "/v1.51/containers/grimsel-dbox-server-1/stop"},
		{http.MethodGet, "/v1.51/containers/grimsel-dbox-server-1/json"},
		{http.MethodPost, "/v1.51/containers/grimsel-dbox-server-1/exec"},
		{http.MethodDelete, "/v1.51/containers/grimsel-docker-proxy"},
		{http.MethodGet, "/v1.51/containers/forged-label-host-svc/json"},
		{http.MethodDelete, "/v1.51/containers/forged-label-host-svc"},
		{http.MethodDelete, "/v1.51/containers/dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
		{http.MethodPost, "/v1.51/containers/prune"},
		{http.MethodPost, "/v1.51/exec/exec-grimsel-1/start"},
		{http.MethodDelete, "/v1.51/volumes/grimsel-data"},
		{http.MethodPost, "/v1.51/volumes/prune"},
		{http.MethodPost, "/v1.51/system/prune"},
	}
	for _, tc := range deniedReqs {
		req, _ := http.NewRequest(tc.method, "http://docker"+tc.path, nil)
		r, err := h.client.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", tc.method, tc.path, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s expected 403, got %d", tc.method, tc.path, r.StatusCode)
		}
	}

	// 4. Privileged exec inside scoped container is rejected with 403.
	privExecReq, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/oh-agent-server-abc123/exec",
		strings.NewReader(`{"Cmd":["id"],"Privileged":true}`))
	privExecResp, err := h.client.Do(privExecReq)
	if err != nil {
		t.Fatal(err)
	}
	privExecResp.Body.Close()
	if privExecResp.StatusCode != http.StatusForbidden {
		t.Fatalf("privileged exec expected 403, got %d", privExecResp.StatusCode)
	}

	// 5. Full lifecycle on scoped oh-agent-server-* (both by name and by 64-char hex ID) succeeds.
	scopedID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	allowedReqs := []struct {
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{http.MethodGet, "/v1.51/containers/oh-agent-server-abc123/json", "", http.StatusOK},
		{http.MethodPost, "/v1.51/containers/" + scopedID + "/start", "", http.StatusNoContent},
		{http.MethodPost, "/v1.51/containers/" + scopedID + "/pause", "", http.StatusNoContent},
		{http.MethodPost, "/v1.51/containers/" + scopedID + "/unpause", "", http.StatusNoContent},
		{http.MethodPost, "/v1.51/containers/" + scopedID + "/stop?t=10", "", http.StatusNoContent},
		{http.MethodGet, "/v1.51/containers/" + scopedID + "/logs?stdout=1", "", http.StatusOK},
		{http.MethodPost, "/v1.51/containers/" + scopedID + "/exec", `{"Cmd":["echo","hi"]}`, http.StatusCreated},
		{http.MethodDelete, "/v1.51/containers/" + scopedID, "", http.StatusNoContent},
		{http.MethodGet, "/v1.51/volumes/openhands-workspace-oh-agent-server-abc123", "", http.StatusOK},
		{http.MethodDelete, "/v1.51/volumes/openhands-workspace-oh-agent-server-abc123", "", http.StatusNoContent},
	}
	for _, tc := range allowedReqs {
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		req, _ := http.NewRequest(tc.method, "http://docker"+tc.path, body)
		r, err := h.client.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", tc.method, tc.path, err)
		}
		r.Body.Close()
		if r.StatusCode != tc.wantStatus {
			t.Fatalf("%s %s expected %d, got %d", tc.method, tc.path, tc.wantStatus, r.StatusCode)
		}
	}

	// 6. HTTP/1.1 Upgrade: tcp hijack on POST /exec/{id}/start succeeds for scoped container.
	conn, err := net.DialTimeout("unix", h.proxySock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial unix for upgrade: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rawUpgradeReq := "POST /v1.51/exec/exec-oh-1/start HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 2\r\n\r\n{}"
	if _, err := conn.Write([]byte(rawUpgradeReq)); err != nil {
		t.Fatalf("write upgrade req: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read upgrade status: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected HTTP 101 UPGRADED, got %q", statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	streamBytes, _ := io.ReadAll(br)
	if string(streamBytes) != "exec-stream-ok" {
		t.Fatalf("expected hijacked exec stream payload, got %q", string(streamBytes))
	}

	// 7. Built-in healthcheck passes against live proxy socket.
	if err := runHealthcheck(h.proxySock); err != nil {
		t.Fatalf("runHealthcheck failed: %v", err)
	}
}

func TestPerSandboxGrimselTokenMintingRollbackAndRevocation(t *testing.T) {
	const adminToken = "grimsel-test-admin-secret-999"

	type mockGrimsel struct {
		mu          sync.Mutex
		failMint    bool
		mintSeq     int
		mintReqs    []map[string]any
		revokedIDs  []string
		authHeaders []string
	}
	mg := &mockGrimsel{}

	grimselSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mg.mu.Lock()
		mg.authHeaders = append(mg.authHeaders, r.Header.Get("Authorization"))
		mg.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/tokens" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mg.mu.Lock()
			fail := mg.failMint
			mg.mintSeq++
			seq := mg.mintSeq
			mg.mintReqs = append(mg.mintReqs, body)
			mg.mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"token_id": fmt.Sprintf("tok_mock_%03d", seq),
				"token":    fmt.Sprintf("grs_secret_sandbox_token_%03d", seq),
				"agent_id": body["agent_id"],
				"group_id": body["group_id"],
				"ambient":  body["ambient"],
			})
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/tokens/") {
			tid := strings.TrimPrefix(r.URL.Path, "/v1/tokens/")
			mg.mu.Lock()
			mg.revokedIDs = append(mg.revokedIDs, tid)
			mg.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"token_id": tid, "revoked": true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer grimselSrv.Close()

	h := startTestHarness(t, func(cfg *Config) {
		cfg.GrimselAdminURL = grimselSrv.URL
		cfg.GrimselAdminToken = adminToken
		cfg.GrimselAgentURL = "http://host.docker.internal:8080"
		cfg.GrimselGroupID = "openhands"
		cfg.GrimselTokenTTLSecs = 1800
		cfg.GrimselTokenAmbient = true
	})

	// 1. Matching sandbox create mints per-sandbox token, injects Env, and revokes on DELETE by hex ID.
	const createdHexID = "1111111111111111111111111111111111111111111111111111111111111111"
	h.daemon.mu.Lock()
	h.daemon.nextCreateID = createdHexID
	h.daemon.mu.Unlock()

	createBody, _ := json.Marshal(map[string]any{
		"Image":  "grimsel-box-openhands:local",
		"Labels": map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
		"Env":    []string{"HOME=/tmp/grimsel-agent-home", "GRIMSEL_SCOPED_TOKEN=stale-should-be-replaced"},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-sb01", bytes.NewReader(createBody))
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}

	h.daemon.mu.Lock()
	gotEnv := anySliceToStrings(t, h.daemon.lastCreateBody["Env"])
	h.daemon.mu.Unlock()

	for _, want := range []string{
		"HOME=/tmp/grimsel-agent-home",
		"GRIMSEL_URL=http://host.docker.internal:8080",
		"GRIMSEL_GROUP_ID=openhands",
		"GRIMSEL_AGENT_ID=oh-sb-sb01",
		"GRIMSEL_SCOPED_TOKEN=grs_secret_sandbox_token_001",
		"OPENHANDS_CONVERSATION_ID=sb01",
	} {
		if !slices.Contains(gotEnv, want) {
			t.Fatalf("expected %q in injected Env, got %v", want, gotEnv)
		}
	}
	if slices.Contains(gotEnv, "GRIMSEL_SCOPED_TOKEN=stale-should-be-replaced") {
		t.Fatalf("stale GRIMSEL_SCOPED_TOKEN was not replaced: %v", gotEnv)
	}

	logs := waitForLogContains(t, h.logBuf, "action=grimsel_mint", 2*time.Second)
	for _, secret := range []string{adminToken, "grs_secret_sandbox_token_001"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("SECRET LEAKED IN PROXY LOGS: found %q in %q", secret, logs)
		}
	}

	// Delete by 64-char hex ID (matching docker-py container.remove()) and confirm automatic token revocation.
	delReq, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.51/containers/"+createdHexID, nil)
	delResp, err := h.client.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE, got %d", delResp.StatusCode)
	}
	waitForLogContains(t, h.logBuf, `token_id="tok_mock_001" target="`, 2*time.Second)
	mg.mu.Lock()
	revoked := slices.Clone(mg.revokedIDs)
	mg.mu.Unlock()
	if !slices.Contains(revoked, "tok_mock_001") {
		t.Fatalf("expected tok_mock_001 to be revoked on container delete, revoked=%v", revoked)
	}

	// 2. Upstream Docker create failure (500) triggers immediate rollback revocation.
	h.daemon.mu.Lock()
	h.daemon.createStatus = http.StatusInternalServerError
	h.daemon.mu.Unlock()

	reqFail, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-sb02", bytes.NewReader(createBody))
	respFail, err := h.client.Do(reqFail)
	if err != nil {
		t.Fatal(err)
	}
	respFail.Body.Close()
	if respFail.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 from upstream create failure, got %d", respFail.StatusCode)
	}
	waitForLogContains(t, h.logBuf, `reason="create_status_500"`, 2*time.Second)
	mg.mu.Lock()
	revoked = slices.Clone(mg.revokedIDs)
	mg.mu.Unlock()
	if !slices.Contains(revoked, "tok_mock_002") {
		t.Fatalf("expected rollback revocation of tok_mock_002 on create 500, revoked=%v", revoked)
	}

	// 3. Grimsel mint failure fails closed with 502 and never forwards container create to Docker.
	h.daemon.mu.Lock()
	h.daemon.createStatus = http.StatusCreated
	h.daemon.lastCreateBody = nil
	h.daemon.mu.Unlock()
	mg.mu.Lock()
	mg.failMint = true
	mg.mu.Unlock()

	reqGrimselFail, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-sb03", bytes.NewReader(createBody))
	respGrimselFail, err := h.client.Do(reqGrimselFail)
	if err != nil {
		t.Fatal(err)
	}
	respGrimselFail.Body.Close()
	if respGrimselFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 fail-closed on Grimsel mint error, got %d", respGrimselFail.StatusCode)
	}
	h.daemon.mu.Lock()
	forwarded := h.daemon.lastCreateBody != nil
	h.daemon.mu.Unlock()
	if forwarded {
		t.Fatalf("container create must NOT reach Docker when Grimsel token minting fails")
	}
}

func TestSystempathsSecurityOptIgnoredIfConfigured(t *testing.T) {
	t.Setenv("INJECT_SECURITY_OPT", "seccomp=unconfined,systempaths=unconfined,apparmor=unconfined")
	t.Setenv("INJECT_UNCONFINED_SYSTEMPATHS", "true")
	cfg, err := LoadConfigFromEnv(log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.InjectSecurityOpt) != 2 || slices.Contains(cfg.InjectSecurityOpt, "systempaths=unconfined") {
		t.Fatalf("systempaths=unconfined should be filtered from InjectSecurityOpt, got %v", cfg.InjectSecurityOpt)
	}
}

func TestMissingHostConfigGetsCreatedAndPathTraversalRejected(t *testing.T) {
	h := startTestHarness(t, nil)

	// 1. Matched create with omitted HostConfig creates HostConfig and injects required fields.
	bodyBytes, _ := json.Marshal(map[string]any{
		"Image":  "grimsel-box-openhands:local",
		"Labels": map[string]any{"sandbox_spec_id": "grimsel-box-openhands:local"},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-nohc", bytes.NewReader(bodyBytes))
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	h.daemon.mu.Lock()
	hc, ok := h.daemon.lastCreateBody["HostConfig"].(map[string]any)
	h.daemon.mu.Unlock()
	if !ok || hc == nil {
		t.Fatalf("expected HostConfig to be created")
	}
	if sec := anySliceToStrings(t, hc["SecurityOpt"]); len(sec) != 2 {
		t.Fatalf("expected 2 SecurityOpt entries, got %v", sec)
	}

	// 2. GET /volumes filters to openhands-workspace-* only.
	vResp, err := h.client.Get("http://docker/v1.51/volumes")
	if err != nil {
		t.Fatal(err)
	}
	var volPayload struct {
		Volumes []map[string]any `json:"Volumes"`
	}
	_ = json.NewDecoder(vResp.Body).Decode(&volPayload)
	vResp.Body.Close()
	if len(volPayload.Volumes) != 1 || volPayload.Volumes[0]["Name"] != "openhands-workspace-oh-agent-server-abc123" {
		t.Fatalf("unexpected filtered volumes: %#v", volPayload.Volumes)
	}

	// 3. Encoded path confusion rejected with 403.
	badReq, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.51/containers/oh-agent-server-1%2f..%2fgrimsel-dbox-server-1", nil)
	badResp, err := h.client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for path confusion, got %d", badResp.StatusCode)
	}
}

func startMockGrimselServer(t *testing.T, adminToken string) (*httptest.Server, *sync.Mutex, *[]map[string]any, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var mintSeq int
	var mintReqs []map[string]any
	var revokedIDs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/tokens" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			mintSeq++
			seq := mintSeq
			mintReqs = append(mintReqs, body)
			mu.Unlock()
			nowNs := time.Now().UnixNano()
			expNs := nowNs + int64(3600)*int64(time.Second)
			writeJSON(w, http.StatusCreated, map[string]any{
				"token_id":      fmt.Sprintf("tok_persist_%04d", seq),
				"token":         fmt.Sprintf("grs_secret_persist_%04d", seq),
				"agent_id":      body["agent_id"],
				"group_id":      body["group_id"],
				"ambient":       body["ambient"],
				"created_at_ns": nowNs,
				"expires_at_ns": expNs,
			})
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/tokens/") {
			tid := strings.TrimPrefix(r.URL.Path, "/v1/tokens/")
			mu.Lock()
			revokedIDs = append(revokedIDs, tid)
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"token_id": tid, "revoked": true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &mintReqs, &revokedIDs
}

func newUnixClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func TestTokenLedgerPersistenceAcrossProxyRestarts(t *testing.T) {
	const adminToken = "grimsel-restart-admin-secret"
	grimselSrv, grimselMu, _, revokedIDs := startMockGrimselServer(t, adminToken)

	dir := t.TempDir()
	upstreamSock := filepath.Join(dir, "upstream.sock")
	proxySock1 := filepath.Join(dir, "proxy1.sock")
	proxySock2 := filepath.Join(dir, "proxy2.sock")
	stateFile := filepath.Join(dir, "state", "tokens.json")

	daemon := newMockDockerDaemon()
	const createdHexID = "2222222222222222222222222222222222222222222222222222222222222222"
	daemon.nextCreateID = createdHexID

	upLn, err := net.Listen("unix", upstreamSock)
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	upSrv := &http.Server{Handler: daemon}
	go func() { _ = upSrv.Serve(upLn) }()
	t.Cleanup(func() { _ = upSrv.Close() })

	baseCfg := func(listenSock string) Config {
		return Config{
			UpstreamSock:                upstreamSock,
			ListenSock:                  listenSock,
			ListenSockMode:              0o660,
			ListenSockGID:               -1,
			TargetImages:                []string{"grimsel-box-openhands:local"},
			TargetLabelKey:              "sandbox_spec_id",
			TargetContainerPrefix:       "oh-agent-server-",
			AllowedVolumePrefix:         "openhands-workspace-",
			InjectSecurityOpt:           []string{"seccomp=unconfined", "apparmor=unconfined"},
			InjectUnconfinedSystempaths: true,
			ScopedContainerAccess:       true,
			SelfContainerName:           "grimsel-docker-proxy",
			StateFile:                   stateFile,
			GrimselAdminURL:               grimselSrv.URL,
			GrimselAdminToken:             adminToken,
			GrimselAgentURL:               "http://host.docker.internal:8080",
			GrimselGroupID:                "openhands",
			GrimselTokenTTLSecs:           3600,
			GrimselTokenAmbient:           true,
		}
	}

	// 1. Start Proxy #1 and create a matching Grimsel container.
	proxy1 := NewDockerProxy(baseCfg(proxySock1), log.New(io.Discard, "", 0))
	ln1, err := listenUnixSocket(proxySock1, 0o660, -1)
	if err != nil {
		t.Fatalf("listen proxy1: %v", err)
	}
	srv1 := &http.Server{Handler: proxy1}
	go func() { _ = srv1.Serve(ln1) }()

	client1 := newUnixClient(proxySock1)
	createBody, _ := json.Marshal(map[string]any{
		"Image": "grimsel-box-openhands:local",
		"Labels": map[string]any{
			"sandbox_spec_id":           "grimsel-box-openhands:local",
			"openhands.conversation_id": "oh-conv-restart-42",
		},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-restart42", bytes.NewReader(createBody))
	resp, err := client1.Do(req)
	if err != nil {
		t.Fatalf("create on proxy1 failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on proxy1, got %d", resp.StatusCode)
	}

	// Verify STATE_FILE was written atomically with 0600 perms and accurate metadata (and NO plaintext token).
	fi, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat STATE_FILE failed: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected STATE_FILE mode 0600, got %04o", fi.Mode().Perm())
	}
	rawState, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read STATE_FILE failed: %v", err)
	}
	if strings.Contains(string(rawState), "grs_secret_persist_") {
		t.Fatalf("plaintext token secret MUST NEVER be persisted in STATE_FILE: %s", string(rawState))
	}
	var ledger map[string]persistedTokenRecord
	if err := json.Unmarshal(rawState, &ledger); err != nil {
		t.Fatalf("unmarshal STATE_FILE failed: %v", err)
	}
	rec, ok := ledger[createdHexID]
	if !ok {
		t.Fatalf("expected container ID %s in STATE_FILE, got %#v", createdHexID, ledger)
	}
	if rec.TokenID != "tok_persist_0001" ||
		rec.AgentID != "oh-sb-oh-conv-restart-42" ||
		rec.ConversationID != "oh-conv-restart-42" ||
		rec.GroupID != "openhands" ||
		rec.IssuedAtUnix <= 0 ||
		rec.ExpiresAtUnix <= rec.IssuedAtUnix {
		t.Fatalf("unexpected persisted token record: %#v", rec)
	}

	// Shut down Proxy #1 completely to simulate a full restart.
	_ = srv1.Close()
	proxy1.Close()

	// 2. Instantiate a brand new Proxy #2 reading from the same STATE_FILE.
	logBuf2 := newLockedBuffer()
	proxy2 := NewDockerProxy(baseCfg(proxySock2), log.New(logBuf2, "", 0))
	ln2, err := listenUnixSocket(proxySock2, 0o660, -1)
	if err != nil {
		t.Fatalf("listen proxy2: %v", err)
	}
	srv2 := &http.Server{Handler: proxy2}
	go func() { _ = srv2.Serve(ln2) }()
	t.Cleanup(func() {
		_ = srv2.Close()
		proxy2.Close()
	})

	client2 := newUnixClient(proxySock2)

	// Verify /healthz on Proxy #2 reports loaded tracked token and writable STATE_FILE.
	hzResp, err := client2.Get("http://docker/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	var hz map[string]any
	_ = json.NewDecoder(hzResp.Body).Decode(&hz)
	hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK || hz["tracked_tokens"] != float64(1) || hz["state_file_writable"] != true {
		t.Fatalf("unexpected /healthz response: status=%d body=%#v", hzResp.StatusCode, hz)
	}

	// Delete the container on Proxy #2 by hex ID -> must revoke the persisted Grimsel token!
	delReq, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.51/containers/"+createdHexID, nil)
	delResp, err := client2.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE on proxy2 failed: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE, got %d", delResp.StatusCode)
	}

	waitForLogContains(t, logBuf2, `token_id="tok_persist_0001"`, 2*time.Second)
	grimselMu.Lock()
	gotRevoked := slices.Clone(*revokedIDs)
	grimselMu.Unlock()
	if !slices.Contains(gotRevoked, "tok_persist_0001") {
		t.Fatalf("expected persisted token tok_persist_0001 to be revoked after restart, revoked=%v", gotRevoked)
	}

	// Verify STATE_FILE no longer contains the deleted container entry.
	rawAfter, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read STATE_FILE after delete failed: %v", err)
	}
	var ledgerAfter map[string]persistedTokenRecord
	if err := json.Unmarshal(rawAfter, &ledgerAfter); err != nil {
		t.Fatalf("unmarshal STATE_FILE after delete failed: %v", err)
	}
	if len(ledgerAfter) != 0 {
		t.Fatalf("expected empty STATE_FILE after container deletion, got %#v", ledgerAfter)
	}
}

func TestConversationIDExtractionPriorityAndEnvDeduplication(t *testing.T) {
	const adminToken = "grimsel-conv-admin-secret"
	grimselSrv, grimselMu, mintReqs, _ := startMockGrimselServer(t, adminToken)

	cases := []struct {
		name         string
		queryName    string
		labels       map[string]any
		env          []string
		wantConvID   string
		wantAgentID  string
		wantEnvCount int
	}{
		{
			name:      "Labels[openhands.conversation_id] wins over Labels[conversation_id], Env, and suffix, deduplicating stale Env",
			queryName: "oh-agent-server-suffix01",
			labels: map[string]any{
				"sandbox_spec_id":           "grimsel-box-openhands:local",
				"openhands.conversation_id": "oh-conv-primary-01",
				"conversation_id":           "oh-conv-secondary-02",
			},
			env: []string{
				"OPENHANDS_CONVERSATION_ID=stale-env-1",
				"OPENHANDS_CONVERSATION_ID=stale-env-2",
				"CONVERSATION_ID=stale-generic-3",
				"HOME=/tmp/grimsel-agent-home",
			},
			wantConvID:   "oh-conv-primary-01",
			wantAgentID:  "oh-sb-oh-conv-primary-01",
			wantEnvCount: 1,
		},
		{
			name:      "Labels[conversation_id] wins over Env and suffix and sanitizes unsafe characters",
			queryName: "oh-agent-server-suffix02",
			labels: map[string]any{
				"sandbox_spec_id":           "grimsel-box-openhands:local",
				"openhands.conversation_id": "   ",
				"conversation_id":           "conv/team:alpha..99",
			},
			env: []string{
				"OPENHANDS_CONVERSATION_ID=env-should-lose",
				"CONVERSATION_ID=generic-should-lose",
			},
			wantConvID:   "conv_team_alpha_99",
			wantAgentID:  "oh-sb-conv_team_alpha_99",
			wantEnvCount: 1,
		},
		{
			name:      "Env OPENHANDS_CONVERSATION_ID wins over Env CONVERSATION_ID and suffix",
			queryName: "oh-agent-server-suffix03",
			labels: map[string]any{
				"sandbox_spec_id": "grimsel-box-openhands:local",
			},
			env: []string{
				"CONVERSATION_ID=generic-conv-loses",
				"OPENHANDS_CONVERSATION_ID=env-oh-conv-77",
				"OPENHANDS_CONVERSATION_ID=duplicate-should-be-dropped",
			},
			wantConvID:   "env-oh-conv-77",
			wantAgentID:  "oh-sb-env-oh-conv-77",
			wantEnvCount: 1,
		},
		{
			name:      "Env CONVERSATION_ID wins over suffix",
			queryName: "oh-agent-server-suffix04",
			labels: map[string]any{
				"sandbox_spec_id": "grimsel-box-openhands:local",
			},
			env: []string{
				"OPENHANDS_CONVERSATION_ID=   ",
				"CONVERSATION_ID=generic-conv-88",
			},
			wantConvID:   "generic-conv-88",
			wantAgentID:  "oh-sb-generic-conv-88",
			wantEnvCount: 1,
		},
		{
			name:      "Fallback to sanitized container suffix when labels and env are absent",
			queryName: "oh-agent-server-fallback-99",
			labels: map[string]any{
				"sandbox_spec_id": "grimsel-box-openhands:local",
			},
			env:          []string{"HOME=/tmp/grimsel-agent-home"},
			wantConvID:   "fallback-99",
			wantAgentID:  "oh-sb-fallback-99",
			wantEnvCount: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startTestHarness(t, func(cfg *Config) {
				cfg.GrimselAdminURL = grimselSrv.URL
				cfg.GrimselAdminToken = adminToken
				cfg.GrimselAgentURL = "http://host.docker.internal:8080"
				cfg.GrimselGroupID = "openhands"
			})

			bodyBytes, _ := json.Marshal(map[string]any{
				"Image":  "grimsel-box-openhands:local",
				"Labels": tc.labels,
				"Env":    tc.env,
			})
			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name="+tc.queryName, bytes.NewReader(bodyBytes))
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatalf("create failed: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("expected 201, got %d", resp.StatusCode)
			}

			h.daemon.mu.Lock()
			gotEnv := anySliceToStrings(t, h.daemon.lastCreateBody["Env"])
			h.daemon.mu.Unlock()

			convEntries := 0
			for _, e := range gotEnv {
				if strings.HasPrefix(e, "OPENHANDS_CONVERSATION_ID=") {
					convEntries++
				}
			}
			if convEntries != tc.wantEnvCount {
				t.Fatalf("expected exactly %d OPENHANDS_CONVERSATION_ID entry (deduplicated), got %d in %v", tc.wantEnvCount, convEntries, gotEnv)
			}
			if !slices.Contains(gotEnv, "OPENHANDS_CONVERSATION_ID="+tc.wantConvID) {
				t.Fatalf("expected OPENHANDS_CONVERSATION_ID=%s, got %v", tc.wantConvID, gotEnv)
			}
			if !slices.Contains(gotEnv, "GRIMSEL_AGENT_ID="+tc.wantAgentID) {
				t.Fatalf("expected GRIMSEL_AGENT_ID=%s, got %v", tc.wantAgentID, gotEnv)
			}

			grimselMu.Lock()
			lastMint := (*mintReqs)[len(*mintReqs)-1]
			grimselMu.Unlock()
			if lastMint["agent_id"] != tc.wantAgentID {
				t.Fatalf("expected Grimsel mint agent_id=%s, got %#v", tc.wantAgentID, lastMint["agent_id"])
			}
			note, _ := lastMint["note"].(string)
			if !strings.Contains(note, "conversation_id="+tc.wantConvID) {
				t.Fatalf("expected Grimsel mint note to carry conversation_id=%s, got %q", tc.wantConvID, note)
			}
		})
	}
}

func TestNonGrimselAttachPassthroughAndHealthzStateCheck(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state", "tokens.json")

	// Point GrimselAdminURL at an intentionally unreachable endpoint to verify non-Grimsel containers NEVER depend on Grimsel.
	h := startTestHarness(t, func(cfg *Config) {
		cfg.StateFile = stateFile
		cfg.GrimselAdminURL = "http://127.0.0.1:1"
		cfg.GrimselAdminToken = "unused-for-non-grimsel"
	})

	// 1. Pulling stock OpenHands runtime image succeeds; arbitrary untrusted image pull is rejected.
	pullStockReq, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/images/create?fromImage=ghcr.io/openhands/agent-server&tag=latest-python", nil)
	pullStockResp, err := h.client.Do(pullStockReq)
	if err != nil {
		t.Fatalf("stock image pull failed: %v", err)
	}
	pullStockResp.Body.Close()
	if pullStockResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for stock OpenHands image pull, got %d", pullStockResp.StatusCode)
	}

	pullEvilReq, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/images/create?fromImage=evil.registry/attacker&tag=latest", nil)
	pullEvilResp, err := h.client.Do(pullEvilReq)
	if err != nil {
		t.Fatalf("evil image pull request failed: %v", err)
	}
	pullEvilResp.Body.Close()
	if pullEvilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted image pull, got %d", pullEvilResp.StatusCode)
	}

	// 2. Non-Grimsel container create passes through cleanly without injection or Grimsel calls.
	const stockHexID = "3333333333333333333333333333333333333333333333333333333333333333"
	h.daemon.mu.Lock()
	h.daemon.nextCreateID = stockHexID
	h.daemon.mu.Unlock()

	stockCreate, _ := json.Marshal(map[string]any{
		"Image":      "ghcr.io/openhands/agent-server:latest-python",
		"Labels":     map[string]any{"sandbox_spec_id": "ghcr.io/openhands/agent-server:latest-python"},
		"HostConfig": map[string]any{"Init": true},
	})
	cReq, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-stock-attach", bytes.NewReader(stockCreate))
	cResp, err := h.client.Do(cReq)
	if err != nil {
		t.Fatalf("non-grimsel create failed: %v", err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for non-grimsel container even when Grimsel is offline, got %d", cResp.StatusCode)
	}

	h.daemon.mu.Lock()
	gotBody := h.daemon.lastCreateBody
	h.daemon.mu.Unlock()
	if _, hasEnv := gotBody["Env"]; hasEnv {
		t.Fatalf("non-grimsel container must NOT receive injected Env, got %#v", gotBody["Env"])
	}

	// 3. POST /containers/{id}/attach with Upgrade: tcp and GET /containers/{id}/attach/ws pass through cleanly.
	conn, err := net.DialTimeout("unix", h.proxySock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial unix for attach: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rawAttach := "POST /v1.51/containers/" + stockHexID + "/attach?stream=1&stdout=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n"
	if _, err := conn.Write([]byte(rawAttach)); err != nil {
		t.Fatalf("write attach req: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 UPGRADED for attach, got %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read attach headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	attachPayload, _ := io.ReadAll(br)
	if string(attachPayload) != "attach-stream-ok" {
		t.Fatalf("expected attach-stream-ok, got %q", string(attachPayload))
	}

	wsResp, err := h.client.Get("http://docker/v1.51/containers/" + stockHexID + "/attach/ws")
	if err != nil {
		t.Fatalf("GET attach/ws failed: %v", err)
	}
	wsBody, _ := io.ReadAll(wsResp.Body)
	wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusOK || string(wsBody) != "attach-ws-ok" {
		t.Fatalf("expected 200 attach-ws-ok, got %d %q", wsResp.StatusCode, string(wsBody))
	}

	// 4. Bind-mounting STATE_FILE directory into a container is rejected with 403.
	evilStateBind, _ := json.Marshal(map[string]any{
		"Image": "ghcr.io/openhands/agent-server:latest-python",
		"HostConfig": map[string]any{
			"Binds": []string{filepath.Dir(stateFile) + ":/stolen-state"},
		},
	})
	bindReq, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name=oh-agent-server-steal-state", bytes.NewReader(evilStateBind))
	bindResp, err := h.client.Do(bindReq)
	if err != nil {
		t.Fatalf("bind mount check failed: %v", err)
	}
	bindResp.Body.Close()
	if bindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when bind-mounting STATE_FILE directory, got %d", bindResp.StatusCode)
	}

	// 5. /healthz and runHealthcheck succeed when STATE_FILE is writable.
	if err := runHealthcheck(h.proxySock); err != nil {
		t.Fatalf("expected healthy proxy with writable STATE_FILE, got %v", err)
	}

	// 6. /healthz and runHealthcheck fail closed (503) when STATE_FILE is invalid/unwritable (e.g., points to a directory).
	badDir := filepath.Join(t.TempDir(), "is-a-dir")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hBad := startTestHarness(t, func(cfg *Config) {
		cfg.StateFile = badDir
	})
	hzBadResp, err := hBad.client.Get("http://docker/healthz")
	if err != nil {
		t.Fatalf("GET /healthz on bad state proxy failed: %v", err)
	}
	hzBadResp.Body.Close()
	if hzBadResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unwritable STATE_FILE, got %d", hzBadResp.StatusCode)
	}
	if err := runHealthcheck(hBad.proxySock); err == nil {
		t.Fatalf("expected runHealthcheck to fail when STATE_FILE is unwritable")
	}
}

func TestConcurrentCreateDeleteTokenLedgerRaceSafety(t *testing.T) {
	const adminToken = "grimsel-race-admin-secret"
	grimselSrv, grimselMu, mintReqs, revokedIDs := startMockGrimselServer(t, adminToken)

	stateDir := filepath.Join(t.TempDir(), "ledger")
	stateFile := filepath.Join(stateDir, "tokens.json")

	h := startTestHarness(t, func(cfg *Config) {
		cfg.StateFile = stateFile
		cfg.GrimselAdminURL = grimselSrv.URL
		cfg.GrimselAdminToken = adminToken
		cfg.GrimselAgentURL = "http://host.docker.internal:8080"
		cfg.GrimselGroupID = "openhands"
	})
	h.daemon.mu.Lock()
	h.daemon.autoUniqueCreateID = true
	h.daemon.mu.Unlock()

	const workers = 20
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("oh-agent-server-race-%02d", i)
			convID := fmt.Sprintf("conv-race-%02d", i)
			bodyBytes, _ := json.Marshal(map[string]any{
				"Image": "grimsel-box-openhands:local",
				"Labels": map[string]any{
					"sandbox_spec_id":           "grimsel-box-openhands:local",
					"openhands.conversation_id": convID,
				},
			})

			req, _ := http.NewRequest(http.MethodPost, "http://docker/v1.51/containers/create?name="+name, bytes.NewReader(bodyBytes))
			resp, err := h.client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("worker %d create error: %w", i, err)
				return
			}
			var created struct {
				ID string `json:"Id"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&created)
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated || decErr != nil || created.ID == "" {
				errCh <- fmt.Errorf("worker %d unexpected create response: status=%d err=%v id=%q", i, resp.StatusCode, decErr, created.ID)
				return
			}

			delReq, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.51/containers/"+created.ID, nil)
			delResp, err := h.client.Do(delReq)
			if err != nil {
				errCh <- fmt.Errorf("worker %d delete error: %w", i, err)
				return
			}
			delResp.Body.Close()
			if delResp.StatusCode != http.StatusNoContent {
				errCh <- fmt.Errorf("worker %d expected 204 on delete, got %d", i, delResp.StatusCode)
				return
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	grimselMu.Lock()
	mintCount := len(*mintReqs)
	revoked := slices.Clone(*revokedIDs)
	grimselMu.Unlock()

	if mintCount != workers {
		t.Fatalf("expected %d minted tokens, got %d", workers, mintCount)
	}
	if len(revoked) != workers {
		t.Fatalf("expected %d revoked tokens, got %d (%v)", workers, len(revoked), revoked)
	}
	uniqueRevoked := make(map[string]struct{}, len(revoked))
	for _, tid := range revoked {
		uniqueRevoked[tid] = struct{}{}
	}
	if len(uniqueRevoked) != workers {
		t.Fatalf("expected %d distinct revoked tokens, got %d (%v)", workers, len(uniqueRevoked), revoked)
	}

	// Verify final STATE_FILE is valid empty JSON, mode 0600, with no leaked temp files.
	fi, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat STATE_FILE failed: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 STATE_FILE perms, got %04o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read STATE_FILE failed: %v", err)
	}
	var finalLedger map[string]persistedTokenRecord
	if err := json.Unmarshal(raw, &finalLedger); err != nil {
		t.Fatalf("final STATE_FILE JSON invalid: %v (raw=%s)", err, string(raw))
	}
	if len(finalLedger) != 0 {
		t.Fatalf("expected empty final STATE_FILE ledger, got %#v", finalLedger)
	}
	dirEntries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("readdir stateDir failed: %v", err)
	}
	for _, de := range dirEntries {
		if strings.HasPrefix(de.Name(), ".tokens-") {
			t.Fatalf("leaked temp state file: %s", de.Name())
		}
	}
}

func anySliceToStrings(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%#v)", v, v)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string element, got %T", item)
		}
		out = append(out, s)
	}
	return out
}
