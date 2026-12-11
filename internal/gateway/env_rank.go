package gateway

import "strings"

// EnvironmentRank orders environments by blast radius. It is used to derive an
// authoritative environment from a set of managed resources (e.g. a pipeline's
// target nodes) so a client can never under-report the environment. Unknown
// names rank between test and staging, i.e. a typo can never lower the scope.
func EnvironmentRank(env string) int {
	switch NormalizeEnvironment(env) {
	case "":
		return 0
	case "global":
		return 1
	case "dev", "development":
		return 20
	case "test", "testing":
		return 50
	case "uat":
		return 60
	case "pre", "preprod", "pre-production":
		return 65
	case "staging", "stage":
		return 80
	case "prod", "production":
		return 100
	default:
		return 70
	}
}

// NormalizeEnvironment lowercases and trims an environment name so comparisons
// and persistence are case-insensitive.
func NormalizeEnvironment(env string) string {
	return strings.ToLower(strings.TrimSpace(env))
}
