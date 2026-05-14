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
	flag.BoolVar(&config.Verbose, "v", true, "Show detailed call stacks")
	flag.Parse()

	fmt.Printf("Go Guard v1.0 | Scanning: %s\n", time.Now().Format(time.RFC822))
	fmt.Println("Go Guard: Scanning for reachable vulnerabilities...")

	//cmd := exec.CommandContext(context.Background(), "govulncheck", "-json", "./...")

	ctx := context.Background()
	//if client must have Go toolchain installed, we can directly invoke the command without exec.Command
	//cmd := scan.Command(ctx, "-json", "./...")
	//if no should change scan mode to binary scan, we can use the following command
	cmd := scan.Command(ctx, "-json", "-mode=binary", "./...")

	pr, pw := io.Pipe()
	cmd.Stdout = pw

	var scanErr error
	go func() {
		defer pw.Close()
		if err := cmd.Start(); err != nil {
			scanErr = err
			return
		}

		_ = cmd.Wait()
	}()

	if scanErr != nil {
		log.Fatalf("Please ensure govulncheck is installed: go install golang.org/x/vuln/cmd/govulncheck@latest: %v", scanErr)
	}

	//Step 2: Read and process the output
	report := service.ProcessStream(pr, config.Verbose)
	_ = cmd.Wait()

	if config.SavePath != "" {
		service.SaveReport(config.SavePath, report)
	}

	//CI/CD
	if config.FailFast && report.TotalFindings > 0 {
		fmt.Printf("\n [FAIL] security gate failed. Found %d issues.\n", report.TotalFindings)
		os.Exit(1)
	}

}
