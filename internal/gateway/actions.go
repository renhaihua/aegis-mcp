package gateway

import "strings"

// builtinReadOnlyTools is the explicit read-only allowlist for the built-in ops
// provider. Anything else under builtin_ops is treated as a write/mutating
// action (fail-closed), so adding a new mutating tool cannot silently skip the
// production approval floor.
var builtinReadOnlyTools = map[string]bool{
	"pipeline_list":   true,
	"pipeline_status": true,
	"deploy_history":  true,
	"node_list":       true,
	"node_status":     true,
	"repo_list":       true,
	"search_logs":     true,
	"read_file":       true,
	"list_directory":  true,
}

// mutatingNameTokens classifies upstream tools by name when the stored HighRisk
// flag has been lowered. HighRisk is admin-editable metadata, so the production
// floor must not depend on it alone.
var mutatingNameTokens = map[string]bool{
	"write": true, "delete": true, "remove": true, "update": true, "create": true,
	"set": true, "put": true, "patch": true, "deploy": true, "run": true,
	"exec": true, "execute": true, "apply": true, "restart": true, "stop": true,
	"start": true, "kill": true, "drop": true, "truncate": true, "alter": true,
	"grant": true, "revoke": true, "chmod": true, "chown": true, "upload": true,
	"push": true, "merge": true, "approve": true, "rollback": true, "scale": true,
	"terminate": true, "destroy": true, "modify": true, "add": true, "enable": true,
	"disable": true, "reset": true, "submit": true, "publish": true, "install": true,
	"uninstall": true, "upgrade": true, "migrate": true, "import": true,
	"restore": true, "commit": true, "cancel": true, "send": true, "post": true,
	"put_file": true, "rename": true, "move": true, "copy": true, "clear": true,
}

// isDeterministicWriteAction classifies a tool call from immutable code-level
// knowledge (provider + tool name), independent of any editable risk metadata.
func isDeterministicWriteAction(provider, toolName string) bool {
	provider = strings.TrimSpace(provider)
	switch provider {
	case "aegis_core":
		return false
	case "builtin_ops":
		readOnly, known := builtinReadOnlyTools[toolName]
		if known {
			return !readOnly
		}
		return true // unknown built-in tool: fail-closed as write
	default:
		return toolNameLooksMutating(toolName)
	}
}

// toolNameLooksMutating tokenizes a tool name on non-alphanumeric separators and
// matches known mutating verbs. Upstream tools are named by their own authors, so
// this is a heuristic; it is combined with the (fail-closed) HighRisk flag.
func toolNameLooksMutating(toolName string) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if name == "" {
		return true
	}
	for _, token := range strings.FieldsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if mutatingNameTokens[token] {
			return true
		}
	}
	return false
}

// isWriteAction is the authority used by the production approval floor and by
// the policy engine risk scope. It is true when either the code-level
// classification or the (fail-closed) stored risk flag says the call mutates
// state, so lowering HighRisk alone cannot open the production floor.
func (g *Gateway) isWriteAction(provider, toolName string) bool {
	if isDeterministicWriteAction(provider, toolName) {
		return true
	}
	return g.isToolHighRisk(provider, toolName)
}
