# rocket2sb

Convert Shadowrocket share-links to the standard vless/vmess/trojan/ss/ssr/hysteria2 format that v2rayN, v2rayNG, NekoBox, NekoRay, and Throne all already accept identically — as a CLI tool or a Telegram bot.

## Why

Shadowrocket exports share-links with a handful of quirks that break every other client:

- **vless/trojan userinfo+host is sometimes whole-blob base64** — `encryption:uuid@host:port` encoded as one base64 chunk before the `?`, no literal `@` in the raw link — instead of the standard plain `uuid@host:port`.
- **Legacy query keys**: `obfs` instead of `type`, `obfsParam` instead of `host`, `peer` instead of `sni`, `tls=1/0` instead of `security=tls/none`, `xtls=1/2` instead of `flow` (`2` = `xtls-rprx-vision`), `fingerprint` instead of `fp`, `remarks` carried in the query string instead of the `#fragment`.
- **VLESS Reality misdetection**: Shadowrocket has been observed to carry `pbk`/`sid` in the query string *without* ever setting `security=reality` — its legacy `tls=1/0` flag predates Reality support, so a Reality config just rides on top of that flag instead of flipping `security` to a Reality-specific value. A config can't actually be Reality without a public key, so `rocket2sb` treats `pbk`'s mere presence as authoritative, instead of silently downgrading Reality configs to plain TLS like naive converters do.

rocket2sb parses all of that and re-serializes it into the one link format every other client already understands identically.

## Features

- **Protocols**: vless, vmess (base64-JSON and Shadowrocket's native `method:uuid@host:port` form), trojan, ss (SIP002), ssr, hysteria2/hy2
- **Canonical output**: vless/trojan links come out in the order NekoBox and v2rayN export them (`type`, `encryption`, `flow`, `sni`, `fp`, `security`, `pbk`, `sid`, ...), with `type=tcp` always present and `fp=chrome` defaulted for Reality
- **VLESS Reality fix**: correctly detects and preserves Reality configs (pbk/sid/spx) that Shadowrocket exports without a proper `security=reality` flag
- **Subscription-aware**: auto-detects and decodes a whole-blob base64 subscription, not just individual links
- **QR codes**: render a scannable QR code per link, either in-terminal (Unicode half-blocks) or as a PNG
- **Two front-ends, one library**: a CLI (`rocket2sb`) and a Telegram bot (`rocket2sb-bot`), both built on the same `internal/rocketconv` package

## Install

Requires Go 1.25+.

```bash
git clone https://github.com/admiralhr99/rocket2sb.git
cd rocket2sb
go build -o rocket2sb ./cmd/rocket2sb
go build -o rocket2sb-bot ./cmd/rocket2sb-bot
go test ./...
```

## CLI usage

```bash
# from a file
./rocket2sb -in shadowrocket_links.txt

# write to a file instead of stdout
./rocket2sb -in shadowrocket_links.txt -out standard_links.txt

# from stdin - also accepts a base64 subscription blob, not just plain links
cat sub.txt | ./rocket2sb

# print a scannable terminal QR code for each normalized link
./rocket2sb -in shadowrocket_links.txt -qr
```

| Flag | Default | Description |
|---|---|---|
| `-in` | `-` (stdin) | Input file: Shadowrocket share-links or a base64 subscription blob |
| `-out` | stdout | Output file for normalized links |
| `-qr` | `false` | Also print a scannable terminal QR code for each link |

## Telegram bot

Long-polls `getUpdates`, normalizes any share-links found in an incoming message, and replies with the normalized links plus a QR photo per link.

### Deploy your own instance

1. Create a bot with [@BotFather](https://t.me/BotFather) and grab the token.
2. Put the token in its own file, readable only by the user that'll run the bot:
   ```bash
   install -m 600 /dev/stdin /var/lib/rocket2sb-bot/token <<< 'YOUR_BOT_TOKEN'
   ```
3. Run it:
   ```bash
   ./rocket2sb-bot -token-file /var/lib/rocket2sb-bot/token
   ```

`-token '<token>'` (inline) also works but leaves the token in your shell history and process list — prefer `-token-file`. Telegram transport errors are logged with the token redacted.

### systemd unit (optional)

```ini
[Unit]
Description=rocket2sb Telegram bot
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/rocket2sb/rocket2sb-bot -token-file /var/lib/rocket2sb-bot/token
Restart=always
RestartSec=5
DynamicUser=yes
StateDirectory=rocket2sb-bot

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now rocket2sb-bot
```

The bot's HTTP client respects `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` (Go's default transport picks them up automatically), so it works behind a proxy on VPSs where `api.telegram.org` is restricted.

## Library

Both front-ends are thin wrappers around `internal/rocketconv`:

```go
import "rocket2sb/internal/rocketconv"

node, err := rocketconv.ParseLink(shadowrocketLink)
link, err := rocketconv.ToShareLink(node)

// or, one call:
link, err := rocketconv.Normalize(shadowrocketLink)
```

## Contributing

Issues and PRs welcome, especially real-world Shadowrocket export quirks this doesn't handle yet. If you hit a link `rocket2sb` can't parse, open an issue with the (sanitized — swap the real UUID/password/domain for placeholders) link shape.

## License

MIT — see [LICENSE](LICENSE).
