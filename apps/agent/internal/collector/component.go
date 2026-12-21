// Package collector reads software inventory metadata. The caller selects and
// opens each source: these parsers do not discover hosts, run package managers,
// execute package scripts or send results over the network.
package collector

// Component is an observed package, middleware, runtime, or framework coordinate,
// not an assessment that a host is affected by a vulnerability.
type Component struct {
	Ecosystem    string
	Name         string
	Version      string
	Architecture string
	InstallPath  string `json:"InstallPath,omitempty"`
}
