package model

import (
	"slices"
	"time"
)

// Agent levels. A node sets its own level (LATTICE_LEVEL); the control plane
// reads it and cannot change it. A level only takes away: it wins over every
// agent flag and over everything the control plane sends.
const (
	// AgentLevelOpen reports and accepts what the agent's flags allow. An
	// agent that reports no level at all is older than levels and behaves
	// like this one.
	AgentLevelOpen = "open"
	// AgentLevelObserve reports as an open node does and takes no orders.
	AgentLevelObserve = "observe"
	// AgentLevelPrivate sends a hello and a heartbeat every
	// AgentPrivateHeartbeat, with the agent version and the OS family
	// (host_facts.os), and requests nothing.
	AgentLevelPrivate = "private"
)

// AgentPrivateHeartbeat is the heartbeat interval of a private node, whatever
// its -interval says. A control plane judges such a node offline against this
// interval.
const AgentPrivateHeartbeat = 5 * time.Minute

// The fixed set of names in AgentLevelReport.Withheld. Where the agent's work
// loop has a step for the item, the name is that step's name in
// AgentHealth.Steps.
const (
	// Orders and settings a node of level observe or private does not take.
	AgentWithheldBeacon      = "beacon"           // the beacon responder
	AgentWithheldDebug       = "debug"            // server-set debug mode and its collection
	AgentWithheldFallbacks   = "fallback_servers" // fallback control planes sent by the server
	AgentWithheldIPResolvers = "ip_resolvers"     // public-IP resolvers chosen by the server
	AgentWithheldIPScript    = "ip_script"        // the public-IP discovery script
	AgentWithheldLogSources  = "log_sources"      // log tailing
	AgentWithheldPrefetch    = "prefetch"         // agent update download ahead of its task
	AgentWithheldTasks       = "tasks"
	AgentWithheldTerminal    = "terminal"
	AgentWithheldTrace       = "trace" // sing-box trace collection

	// What a node of level private leaves out besides.
	AgentWithheldAddresses    = "addresses"     // public, internal and WireGuard addresses
	AgentWithheldConfig       = "config"        // the agent config poll
	AgentWithheldGuardReality = "guard_reality" // firewall and listener reality
	AgentWithheldHostFacts    = "host_facts"    // everything in HostFacts but the OS family
	AgentWithheldHostname     = "hostname"
	AgentWithheldInventory    = "inventory" // sing-box inventory
	AgentWithheldLogins       = "logins"    // ssh login events
	AgentWithheldMetrics      = "metrics"
	AgentWithheldMonitors     = "monitors" // checks run from this node
	AgentWithheldServices     = "services" // fact batches: services, containers, sockets, certificates
	AgentWithheldUsage        = "usage"    // proxy usage
)

// AgentLevelReport is what a node says about its own level, as top-level keys
// of every hello and heartbeat body. An agent older than levels sends none of
// them, and a server older than levels ignores them.
type AgentLevelReport struct {
	// Level is an AgentLevel* value.
	Level string `json:"level,omitempty"`
	// Withheld lists, sorted, the AgentWithheld* items the level takes away.
	// Local vetoes such as -no-exec are not in it.
	Withheld []string `json:"withheld,omitempty"`
	// Frozen: the operator froze the node by hand. It starts no task, script
	// or terminal and goes on reporting.
	Frozen bool `json:"frozen,omitempty"`
}

// ValidAgentLevel reports whether level is an AgentLevel* value.
func ValidAgentLevel(level string) bool {
	return level == AgentLevelOpen || level == AgentLevelObserve || level == AgentLevelPrivate
}

// AgentWithheldAt returns the items a level withholds, sorted, and nil for
// open and for an unknown level. Private withholds the whole fixed set, so
// AgentWithheldAt(AgentLevelPrivate) is also the list to check a report
// against.
func AgentWithheldAt(level string) []string {
	if level != AgentLevelObserve && level != AgentLevelPrivate {
		return nil
	}
	items := []string{
		AgentWithheldBeacon, AgentWithheldDebug, AgentWithheldFallbacks, AgentWithheldIPResolvers,
		AgentWithheldIPScript, AgentWithheldLogSources, AgentWithheldPrefetch, AgentWithheldTasks,
		AgentWithheldTerminal, AgentWithheldTrace,
	}
	if level == AgentLevelPrivate {
		items = append(items,
			AgentWithheldAddresses, AgentWithheldConfig, AgentWithheldGuardReality, AgentWithheldHostFacts,
			AgentWithheldHostname, AgentWithheldInventory, AgentWithheldLogins, AgentWithheldMetrics,
			AgentWithheldMonitors, AgentWithheldServices, AgentWithheldUsage)
	}
	slices.Sort(items)
	return items
}
