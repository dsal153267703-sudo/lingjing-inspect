// Package collector reads software inventory metadata. The caller selects and
// opens each source: these parsers do not discover hosts, run package managers,
// execute package scripts or send results over the network.
package collector

// Component is an observed package coordinate, not an assessment that a host
// is affected by a vulnerability. Architecture is empty when not declared.
type Component struct {
	Ecosystem    string
	Name         string
	Version      string
	Architecture string
}
