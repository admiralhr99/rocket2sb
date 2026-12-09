// rocket2sb-bot: Telegram bot front-end for rocketconv. Long-polls
// getUpdates, normalizes any Shadowrocket/vless/vmess/trojan/ss/ssr/
// hysteria2 share-links found in an incoming message using the same
// logic as the rocket2sb CLI (internal/rocketconv), and replies with
// the normalized links plus a scannable QR photo per link.
//
// Rewritten 2026-08-04: the previously deployed rocket2sb-bot binary's
// wrapper source (Telegram polling/message-handling code) could not be
// located - its retained build symbols point at a
// "rocket2sb/internal/rocketconv" package that no longer existed in the
// checked-out source, meaning it predates a refactor and the wrapper
// itself was never recovered. This is a clean reimplementation of that
// role against the current (bug-fixed, hysteria2-aware) rocketconv
// package, keeping the exact same deployment contract as the unit that
// was already running (rocket2sb-bot.service, systemd
// ExecStart=/opt/rocket2sb/rocket2sb-bot -token-file <path>) so the
// existing systemd unit works unchanged.
//
// Build:
//   cd rocket2sb && go build -o rocket2sb-bot ./cmd/rocket2sb-bot
// Run:
//   ./rocket2sb-bot -token-file /var/lib/rocket2sb-bot/token
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"rocket2sb/internal/rocketconv"
)

const (
	apiBase           = "https://api.telegram.org/bot"
	longPollTimeoutS  = 30
	httpClientTimeout = 40 * time.Second // must exceed longPollTimeoutS
	maxMessageLen     = 3500             // stay comfortably under Telegram's 4096 char limit
)

// ---------------------------------------------------------------------------
// minimal Telegram Bot API client - only what this bot needs
// ---------------------------------------------------------------------------

type botClient struct {
	token      string
	httpClient *http.Client
}

func newBotClient(token string) *botClient {
	return &botClient{
		token: token,
		// Deliberately not setting Transport: http.Client's zero-value
		// Transport falls back to http.DefaultTransport, which honors
		// HTTP_PROXY/HTTPS_PROXY/NO_PROXY via http.ProxyFromEnvironment.
		httpClient: &http.Client{Timeout: httpClientTimeout},
	}
}

// scrub removes the bot token from err before it can reach a log line.
// net/http wraps transport failures (timeouts, resets, DNS errors) in a
// *url.Error whose message embeds the full request URL, and for the
// Telegram Bot API that URL carries the token in its path
// (https://api.telegram.org/bot<TOKEN>/getUpdates). The error chain is
// preserved (errors.Is/As keep working); only the URL text is redacted.
func (c *botClient) scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && c.token != "" {
		ue.URL = strings.ReplaceAll(ue.URL, c.token, "<token>")
	}
	return err
}

type apiResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	Description string `json:"description"`
	ErrorCode   int    `json:"error_code"`
}

type update struct {
	UpdateID int64    `json:"update_id"`
	Message  *message `json:"message"`
}

type message struct {
	MessageID int64  `json:"message_id"`
	Text      string `json:"text"`
	Chat      chat   `json:"chat"`
}

type chat struct {
	ID int64 `json:"id"`
}

func (c *botClient) call(ctx context.Context, method string, form url.Values, out any) error {
	endpoint := apiBase + c.token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build request: %w", c.scrub(err))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, c.scrub(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s: read body: %w", method, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s: decode body: %w (raw: %s)", method, err, truncate(string(body), 300))
	}
	return nil
}

func (c *botClient) getUpdates(ctx context.Context, offset int64) ([]update, error) {
	form := url.Values{
		"timeout": {strconv.Itoa(longPollTimeoutS)},
		"offset":  {strconv.FormatInt(offset, 10)},
	}
	var resp apiResponse[[]update]
	if err := c.call(ctx, "getUpdates", form, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("getUpdates: api error %d: %s", resp.ErrorCode, resp.Description)
	}
	return resp.Result, nil
}

func (c *botClient) sendMessage(ctx context.Context, chatID int64, text string) error {
	form := url.Values{
		"chat_id":                  {strconv.FormatInt(chatID, 10)},
		"text":                     {text},
		"disable_web_page_preview": {"true"},
	}
	var resp apiResponse[json.RawMessage]
	if err := c.call(ctx, "sendMessage", form, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("sendMessage: api error %d: %s", resp.ErrorCode, resp.Description)
	}
	return nil
}

// sendPhoto uploads a PNG (multipart/form-data - Telegram doesn't accept
// raw binary over the urlencoded form the other calls use).
func (c *botClient) sendPhoto(ctx context.Context, chatID int64, png []byte, caption string) error {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	if err := w.WriteField("chat_id", strconv.FormatInt(chatID, 10)); err != nil {
		return fmt.Errorf("sendPhoto: write chat_id field: %w", err)
	}
	if caption != "" {
		if err := w.WriteField("caption", caption); err != nil {
			return fmt.Errorf("sendPhoto: write caption field: %w", err)
		}
	}
	part, err := w.CreateFormFile("photo", "qr.png")
	if err != nil {
		return fmt.Errorf("sendPhoto: create photo field: %w", err)
	}
	if _, err := part.Write(png); err != nil {
		return fmt.Errorf("sendPhoto: write photo bytes: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("sendPhoto: close multipart writer: %w", err)
	}

	endpoint := apiBase + c.token + "/sendPhoto"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &buf)
	if err != nil {
		return fmt.Errorf("sendPhoto: build request: %w", c.scrub(err))
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sendPhoto: %w", c.scrub(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("sendPhoto: read body: %w", err)
	}
	var apiResp apiResponse[json.RawMessage]
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return fmt.Errorf("sendPhoto: decode body: %w (raw: %s)", err, truncate(string(body), 300))
	}
	if !apiResp.OK {
		return fmt.Errorf("sendPhoto: api error %d: %s", apiResp.ErrorCode, apiResp.Description)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---------------------------------------------------------------------------
// message handling
// ---------------------------------------------------------------------------

const usageText = `Send me one or more Shadowrocket/vless/vmess/trojan/ss/ssr/hysteria2 share-links (or a base64 subscription blob) and I'll reply with the normalized standard-format links (the one format v2rayN, v2rayNG, NekoBox, NekoRay and Throne all accept identically), plus a scannable QR code for each one.`

func handleMessage(ctx context.Context, c *botClient, m *message) {
	text := strings.TrimSpace(m.Text)

	switch text {
	case "/start", "/help":
		if err := c.sendMessage(ctx, m.Chat.ID, usageText); err != nil {
			log.Printf("error: sendMessage(usage) to chat %d: %v", m.Chat.ID, err)
		}
		return
	}

	lines := rocketconv.ExtractLines(text)
	if len(lines) == 0 {
		if err := c.sendMessage(ctx, m.Chat.ID, "Didn't find any share-links in that message.\n\n"+usageText); err != nil {
			log.Printf("error: sendMessage(no-links) to chat %d: %v", m.Chat.ID, err)
		}
		return
	}

	type result struct {
		tag  string
		link string
	}
	var normalized []result
	var failures []string
	for i, line := range lines {
		n, err := rocketconv.ParseLink(line)
		if err != nil {
			failures = append(failures, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		link, err := rocketconv.ToShareLink(n)
		if err != nil {
			failures = append(failures, fmt.Sprintf("line %d: re-serialize: %v", i+1, err))
			continue
		}
		normalized = append(normalized, result{tag: n.Tag, link: link})
	}

	if len(normalized) == 0 {
		msg := "Couldn't parse any of those as a supported share-link.\n\n" + strings.Join(failures, "\n")
		if err := c.sendMessage(ctx, m.Chat.ID, truncate(msg, maxMessageLen)); err != nil {
			log.Printf("error: sendMessage(all-failed) to chat %d: %v", m.Chat.ID, err)
		}
		return
	}

	// Reply with all normalized links first (chunked to stay under
	// Telegram's message length limit), so the text is available even if
	// QR rendering/sending has trouble for one of them.
	var linksOnly []string
	for _, r := range normalized {
		linksOnly = append(linksOnly, r.link)
	}
	body := strings.Join(linksOnly, "\n\n")
	if len(failures) > 0 {
		body += fmt.Sprintf("\n\n(%d line(s) skipped: %s)", len(failures), strings.Join(failures, "; "))
	}
	for _, chunk := range chunkString(body, maxMessageLen) {
		if err := c.sendMessage(ctx, m.Chat.ID, chunk); err != nil {
			log.Printf("error: sendMessage(links) to chat %d: %v", m.Chat.ID, err)
		}
	}

	// Then a QR photo per normalized link.
	for _, r := range normalized {
		png, err := rocketconv.RenderQRPNG(r.link)
		if err != nil {
			log.Printf("error: qr render for chat %d, tag %q: %v", m.Chat.ID, r.tag, err)
			continue
		}
		caption := r.tag
		if err := c.sendPhoto(ctx, m.Chat.ID, png, caption); err != nil {
			log.Printf("error: sendPhoto to chat %d, tag %q: %v", m.Chat.ID, r.tag, err)
		}
	}
}

// chunkString splits s into pieces of at most n runes, breaking on blank
// lines where possible so a single link's link+blank-line separator isn't
// split mid-link.
func chunkString(s string, n int) []string {
	if len(s) <= n {
		return []string{s}
	}
	var chunks []string
	for len(s) > 0 {
		if len(s) <= n {
			chunks = append(chunks, s)
			break
		}
		cut := strings.LastIndex(s[:n], "\n\n")
		if cut <= 0 {
			cut = n
		}
		chunks = append(chunks, strings.TrimSpace(s[:cut]))
		s = strings.TrimSpace(s[cut:])
	}
	return chunks
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func readToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file %s: %w", path, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return token, nil
}

func main() {
	tokenFile := flag.String("token-file", "", "path to a file containing only the bot token (preferred)")
	token := flag.String("token", "", "bot token directly (avoid in production - prefer -token-file)")
	flag.Parse()

	var tok string
	var err error
	switch {
	case *tokenFile != "":
		tok, err = readToken(*tokenFile)
	case *token != "":
		tok = *token
	default:
		err = errors.New("must set -token-file or -token")
	}
	if err != nil {
		log.Fatalf("fatal: %v", err)
	}

	log.Printf("rocket2sb-bot starting, long-polling Telegram getUpdates")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := newBotClient(tok)

	var offset int64
	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutdown signal received, exiting")
			return
		default:
		}

		updates, err := client.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				log.Printf("shutdown signal received, exiting")
				return
			}
			log.Printf("error: getUpdates: %v (retrying in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < maxBackoff {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second // reset on success

		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.Message == nil || strings.TrimSpace(u.Message.Text) == "" {
				continue
			}
			handleMessage(ctx, client, u.Message)
		}
	}
}
