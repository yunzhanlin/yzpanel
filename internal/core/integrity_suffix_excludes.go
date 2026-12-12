package core

import "regexp"

var integritySuffix = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)

func ValidIntegritySuffixExcludes(id, action string, suffixes []string) bool {
	if len(suffixes) == 0 {
		return true
	}
	if id != IntegrityKernelEnterpriseApplication || action != "baseline" || len(suffixes) > 16 {
		return false
	}
	seen := make(map[string]bool, len(suffixes))
	for _, suffix := range suffixes {
		if !integritySuffix.MatchString(suffix) || seen[suffix] {
			return false
		}
		seen[suffix] = true
	}
	return true
}
