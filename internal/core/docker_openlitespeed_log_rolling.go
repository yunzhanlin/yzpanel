package core

type OpenLiteSpeedLogRolling struct {
	Kind            string `json:"kind"`
	KeepDays        *int   `json:"keep_days,omitempty"`
	CompressArchive *bool  `json:"compress_archive,omitempty"`
	Size            string `json:"size"`
}

func (setting OpenLiteSpeedLogRolling) Valid() bool {
	if setting.Kind != "access" && setting.Kind != "error" {
		return false
	}
	size, valid := ParseOpenLiteSpeedPHPSize(setting.Size)
	return valid && (setting.Size == "0" || size >= 1<<20 && size <= 1<<30) &&
		(setting.KeepDays == nil || *setting.KeepDays >= 0 && *setting.KeepDays <= 3650)
}

func (setting OpenLiteSpeedLogRolling) Matches(actual OpenLiteSpeedLogRolling) bool {
	return actual.Valid() && setting.Kind == actual.Kind && setting.Size == actual.Size &&
		(setting.KeepDays == nil || actual.KeepDays != nil && *setting.KeepDays == *actual.KeepDays) &&
		(setting.CompressArchive == nil || actual.CompressArchive != nil && *setting.CompressArchive == *actual.CompressArchive)
}
