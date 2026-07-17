package main

import (
	"context"
	"flag"
	"fmt"
	"goguard/internal/models"
	"goguard/internal/service"
	"io"
	"log"
	"os"
	"time"

	"golang.org/x/vuln/scan"
)

func main() {
	config := models.Config{}
	flag.StringVar(&config.SavePath, "out", "", "Path to save the vulnerability report (JSON format)")
	flag.BoolVar(&config.FailFast, "fail", false, "Exit with code 1 if vulnerabilities are found (for CI/CD)")
	flag.BoolVar(&config.Verbose, "v", false, "Show detailed call stacks")
	// -mode controls the scan strategy:
	//   source (default) — requires Go toolchain; uses call graph analysis for precise reachability.
	//   binary           — works on a pre-compiled binary; no Go toolchain needed on the scan machine.
	//                      Usage: goguard -mode=binary ./path/to/binary
	flag.StringVar(&config.Mode, "mode", "source", "Scan mode: 'source' (requires Go toolchain) or 'binary' (pre-compiled binary path)")
	flag.Parse()

	fmt.Printf("Go Guard v1.0 | Scanning: %s\n", time.Now().Format(time.RFC822))
	fmt.Println("Go Guard: Scanning for reachable vulnerabilities...")

	ctx := context.Background()

	var cmd *scan.Cmd
	switch config.Mode {
	case "binary":
		target := "./..."
		if args := flag.Args(); len(args) > 0 {
			// Allow the caller to specify an explicit binary path, e.g.:
			//   goguard -mode=binary ./bin/myapp
			target = args[0]
		}
		fmt.Printf("Scan mode: binary (%s)\n", target)
		cmd = scan.Command(ctx, "-json", "-mode=binary", target)

	default:

		fmt.Println("Scan mode: source (./...)")
		cmd = scan.Command(ctx, "-json", "./...")
	}

	// Pipe stderr to the terminal so any govulncheck warnings or build errors are visible.
	// Without this, a misconfigured module or missing go.sum would look like a clean scan.
	cmd.Stderr = os.Stderr

	pr, pw := io.Pipe()
	cmd.Stdout = pw

	// Run govulncheck in a goroutine so we can stream and process its JSON output
	// concurrently. The pipe blocks until the writer (govulncheck) closes its end,
	// which happens naturally when the process exits via defer pw.Close().
	errCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		if err := cmd.Start(); err != nil {
			errCh <- err
			return
		}
		// Wait() is called exactly once here; reading from errCh after ProcessStream
		// returns ensures we don't block on the channel before the pipe is fully drained.
		errCh <- cmd.Wait()
	}()

	report := service.ProcessStream(pr, config.Verbose)

	if err := <-errCh; err != nil {
		log.Fatalf("govulncheck failed (ensure it is installed: go install golang.org/x/vuln/cmd/govulncheck@latest): %v", err)
	}

	if config.SavePath != "" {
		service.SaveReport(config.SavePath, report)
	}

	// CI/CD gate: exit 1 so pipelines can block a deploy when vulnerabilities are found.
	if config.FailFast && report.TotalFindings > 0 {
		fmt.Printf("\n [FAIL] security gate failed. Found %d issues.\n", report.TotalFindings)
		os.Exit(1)
	}
}
