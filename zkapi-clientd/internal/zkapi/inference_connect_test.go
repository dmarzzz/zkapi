package zkapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const connectTestBody = `{"model":"test/model","messages":[]}`

// connectFixture sends one inference request over a transport whose first
// `refused` connections fail. It returns the connections tried, the bodies
// the provider received and the error.
func connectFixture(t *testing.T, refused int32, provider http.HandlerFunc) (dials int32, received []string, err error) {
	t.Helper()
	old := inferenceConnectRetryDelay
	inferenceConnectRetryDelay = time.Millisecond
	defer func() { inferenceConnectRetryDelay = old }()
	bodies := make(chan string, 8)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies <- string(raw)
		provider(w, r)
	}))
	defer upstream.Close()
	var tried atomic.Int32
	transport := upstream.Client().Transport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if tried.Add(1) <= refused {
			return nil, errors.New("SOCKS5 connect failed")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	c, err := New(Config{BridgeToken: testBridgeToken, InferenceBaseURL: upstream.URL, HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/chat/completions", bytes.NewReader([]byte(connectTestBody)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer lease-key")
	response, err := c.sendInference(req)
	if err == nil {
		response.Body.Close()
	}
	upstream.Close() // waits for the handlers
	close(bodies)
	for body := range bodies {
		received = append(received, body)
	}
	return tried.Load(), received, err
}

func answer(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) }

func TestDirectManifestRetriesAnInferenceConnectionThatNeverOpened(t *testing.T) {
	direct := "direct"
	writeCustomManifest(t, &direct)
	dials, received, err := connectFixture(t, 2, answer)
	if err != nil || dials != 3 || len(received) != 1 || received[0] != connectTestBody {
		t.Fatalf("dials=%d received=%q err=%v", dials, received, err)
	}
	dials, received, err = connectFixture(t, 100, answer)
	if err == nil || dials != inferenceConnectAttempts || len(received) != 0 {
		t.Fatalf("the retry has no bound: dials=%d received=%q err=%v", dials, received, err)
	}
}

func TestSentInferenceIsNeverRetried(t *testing.T) {
	direct := "direct"
	writeCustomManifest(t, &direct)
	// The provider took the request and dropped the connection.
	dials, received, err := connectFixture(t, 0, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if err == nil || dials != 1 || len(received) != 1 {
		t.Fatalf("dials=%d received=%d err=%v", dials, len(received), err)
	}
	// A body given up as unsent cannot be sent later.
	body := &unsentBody{Reader: strings.NewReader(connectTestBody)}
	if !body.revoke() {
		t.Fatal("an untouched body counts as sent")
	}
	if n, err := body.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatal("a revoked body was read")
	}
	body = &unsentBody{Reader: strings.NewReader(connectTestBody)}
	if raw, err := io.ReadAll(body); err != nil || string(raw) != connectTestBody || body.revoke() {
		t.Fatalf("a read body counts as unsent: %q %v", raw, err)
	}
}

func TestOADeploymentsTryInferenceOnce(t *testing.T) {
	t.Setenv(DeploymentManifestEnv, "")
	dials, received, err := connectFixture(t, 1, answer)
	if err == nil || dials != 1 || len(received) != 0 {
		t.Fatalf("dials=%d received=%d err=%v", dials, len(received), err)
	}
}
