package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testToken = "123456789:AAFakeTokenForTestsOnly_abcdefghijklmnop"

// failingTransport makes every request fail the way a real network error
// does: http.Client wraps whatever RoundTrip returns in a *url.Error that
// carries the full request URL (token included).
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func testClient(err error) *botClient {
	c := newBotClient(testToken)
	c.httpClient = &http.Client{Transport: failingTransport{err: err}, Timeout: time.Second}
	return c
}

func TestTransportErrorsDoNotLeakToken(t *testing.T) {
	ctx := context.Background()
	c := testClient(errors.New("connection reset by peer"))

	calls := map[string]func() error{
		"getUpdates":  func() error { _, err := c.getUpdates(ctx, 0); return err },
		"sendMessage": func() error { return c.sendMessage(ctx, 1, "hi") },
		"sendPhoto":   func() error { return c.sendPhoto(ctx, 1, []byte("png"), "cap") },
	}
	for name, fn := range calls {
		err := fn()
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if strings.Contains(err.Error(), testToken) {
			t.Fatalf("%s: token leaked in error: %v", name, err)
		}
		if !strings.Contains(err.Error(), "connection reset by peer") {
			t.Fatalf("%s: root cause lost: %v", name, err)
		}
		if !strings.Contains(err.Error(), "<token>") {
			t.Fatalf("%s: expected redaction marker in %q", name, err.Error())
		}
	}
}

func TestScrubKeepsErrorChain(t *testing.T) {
	c := testClient(context.DeadlineExceeded)
	_, err := c.getUpdates(context.Background(), 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("errors.Is(DeadlineExceeded) must still hold, got %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("token leaked: %v", err)
	}
}

func TestScrubIgnoresNonURLErrors(t *testing.T) {
	c := newBotClient(testToken)
	plain := errors.New("plain")
	if got := c.scrub(plain); got != plain {
		t.Fatalf("scrub must return non-url errors untouched, got %v", got)
	}
	if got := c.scrub(nil); got != nil {
		t.Fatalf("scrub(nil) must be nil, got %v", got)
	}
}
