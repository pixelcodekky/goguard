package models

type Config struct {
	SavePath string
	FailFast bool
	Verbose  bool
	// Mode controls how govulncheck analyzes the target.
	// "source" requires the Go toolchain and gives the most accurate reachability results.
	// "binary" works on a pre-compiled binary — useful when the Go toolchain is not installed
	// on the scanning machine (e.g. a minimal CI runner or a deploy host).
	Mode string
}

type FindingsReport struct {
	Timestamp       string    `json:"timestamp"`
	TotalFindings   int       `json:"total_findings"`
	Vulnerabilities []Finding `json:"vulnerabilities"`
}

type GovulnMessage struct {
	Finding *Finding `json:"finding,omitempty"`
}

type Finding struct {
	OSV          string   `json:"osv,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	Trace        []Frame  `json:"trace,omitempty"`
	Modules      []Module `json:"modules,omitempty"`
}

type Module struct {
	Path         string `json:"path"`
	FoundVersion string `json:"found_version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

type Frame struct {
	Module   string    `json:"module"`
	Package  string    `json:"package"`
	Function string    `json:"function"`
	Position *Position `json:"position,omitempty"`
}

type Position struct {
	Filename string `json:"filename"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}
