package service

import (
	"bufio"
	"encoding/json"
	"fmt"
	"goguard/internal/models"
	"io"
	"log"
	"os"
	"time"
)

type VulnCheckService interface {
	ProcessStream(r io.Reader) error
	PrintFinding(f *models.Finding)
}

func ProcessStream(r io.Reader, verbose bool) models.FindingsReport {
	scanner := bufio.NewScanner(r)

	report := models.FindingsReport{
		Timestamp:       time.Now().Format(time.RFC3339),
		Vulnerabilities: []models.Finding{},
	}

	for scanner.Scan() {
		var msg models.GovulnMessage
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}

		if msg.Finding != nil {
			report.Vulnerabilities = append(report.Vulnerabilities, *msg.Finding)
			PrintFinding(*msg.Finding, verbose)
		}
	}

	report.TotalFindings = len(report.Vulnerabilities)

	if report.TotalFindings == 0 {
		fmt.Println("\nClean scan! No reachable vulnerabilities found.")
	}

	return report
}

func PrintFinding(f models.Finding, verbose bool) {
	fmt.Printf("\nVulnerability found: [ %s ]\n", f.OSV)

	if f.FixedVersion != "" {
		fmt.Printf("Recommendation in version: %s\n", f.FixedVersion)
	}

	if verbose && len(f.Trace) > 0 {
		entry := f.Trace[0]
		loc := "unknown location"
		if entry.Position != nil {
			loc = fmt.Sprintf("%s:%d", entry.Position.Filename, entry.Position.Line)
		}

		fmt.Printf("First reachable trace: %s.%s at %s\n", entry.Package, entry.Function, loc)
	}

}

func SaveReport(path string, report models.FindingsReport) {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		log.Printf("Failed to serialize report: %v\n", err)
		return
	}

	err = os.WriteFile(path, data, 0644)
	if err != nil {
		log.Printf("Failed to save report to %s: %v\n", path, err)
	} else {
		fmt.Printf("\n Report saved to : %s\n", path)
	}

}
