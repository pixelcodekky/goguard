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
	flag.Parse()

	fmt.Printf("Go Guard v1.0 | Scanning: %s\n", time.Now().Format(time.RFC822))
	fmt.Println("Go Guard: Scanning for reachable vulnerabilities...")

	//cmd := exec.CommandContext(context.Background(), "govulncheck", "-json", "./...")

	ctx := context.Background()
	cmd := scan.Command(ctx, "-json", "./...")
	cmd.Stderr = os.Stderr

	pr, pw := io.Pipe()
	cmd.Stdout = pw

	errCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		if err := cmd.Start(); err != nil {
			errCh <- err
			return
		}
		errCh <- cmd.Wait()
	}()

	report := service.ProcessStream(pr, config.Verbose)

	if err := <-errCh; err != nil {
		log.Fatalf("govulncheck failed (ensure it is installed: go install golang.org/x/vuln/cmd/govulncheck@latest): %v", err)
	}

	if config.SavePath != "" {
		service.SaveReport(config.SavePath, report)
	}

	//CI/CD
	if config.FailFast && report.TotalFindings > 0 {
		fmt.Printf("\n [FAIL] security gate failed. Found %d issues.\n", report.TotalFindings)
		os.Exit(1)
	}

}
