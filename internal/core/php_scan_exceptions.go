package core

func PHPScanExceptionAction(action string) bool {
	switch action {
	case "scan-exceptions", "save-scan-exception", "remove-scan-exception":
		return true
	default:
		return false
	}
}
