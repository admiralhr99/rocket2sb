// rocket2sb CLI: normalizes Shadowrocket share-links into the standard
// vless/vmess/trojan/ss/ssr/hysteria2 share-link format. See
// internal/rocketconv for the actual parsing/serialization logic shared
// with cmd/rocket2sb-bot.
//
// Build:
//   cd rocket2sb && go build -o rocket2sb ./cmd/rocket2sb
// Run:
//   ./rocket2sb -in shadowrocket_links.txt
//   ./rocket2sb -in shadowrocket_links.txt -out standard_links.txt
//   cat sub.txt | ./rocket2sb            # also accepts a base64 subscription blob on stdin
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"rocket2sb/internal/rocketconv"
)

func readInput(path string) (string, error) {
	if path == "" || path == "-" {
		raw, err := readAllStdin()
		return string(raw), err
	}
	raw, err := os.ReadFile(path)
	return string(raw), err
}

func readAllStdin() ([]byte, error) {
	r := bufio.NewReader(os.Stdin)
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			sb.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return []byte(sb.String()), nil
}

func main() {
	inPath := flag.String("in", "-", "input file (Shadowrocket share-links or base64 subscription blob); '-' = stdin")
	outPath := flag.String("out", "", "output file for normalized links (default: stdout)")
	showQR := flag.Bool("qr", false, "also print a scannable terminal QR code for each normalized link")
	flag.Parse()

	input, err := readInput(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: reading input: %v\n", err)
		os.Exit(1)
	}

	lines := rocketconv.ExtractLines(input)
	if len(lines) == 0 {
		fmt.Fprintln(os.Stderr, "error: no share-links found in input")
		os.Exit(1)
	}

	var out []string
	for i, line := range lines {
		link, err := rocketconv.Normalize(line)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warn: line %d: %v\n", i+1, err)
			continue
		}
		out = append(out, link)
	}
	if len(out) == 0 {
		fmt.Fprintln(os.Stderr, "error: nothing parsed successfully")
		os.Exit(1)
	}

	result := strings.Join(out, "\n") + "\n"
	if *outPath == "" {
		fmt.Print(result)
	} else if err := os.WriteFile(*outPath, []byte(result), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write %s: %v\n", *outPath, err)
		os.Exit(1)
	} else {
		fmt.Fprintf(os.Stderr, "wrote %d link(s) to %s\n", len(out), *outPath)
	}

	if *showQR {
		for _, link := range out {
			qrStr, err := rocketconv.RenderQRTerminal(link)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warn: qr render: %v\n", err)
				continue
			}
			fmt.Println()
			fmt.Print(qrStr)
		}
	}
}
