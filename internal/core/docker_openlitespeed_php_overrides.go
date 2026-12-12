package core

import "strconv"

type OpenLiteSpeedPHPOverrides struct {
	MemoryMiB           *int    `json:"memory_mib"`
	MaxExecutionSeconds *int    `json:"max_execution_seconds"`
	UploadMaxSize       *string `json:"upload_max_filesize,omitempty"`
	PostMaxSize         *string `json:"post_max_size,omitempty"`
	MaxInputVars        *int    `json:"max_input_vars,omitempty"`
	MaxFileUploads      *int    `json:"max_file_uploads,omitempty"`
}

func ValidOpenLiteSpeedPHPOverrides(in OpenLiteSpeedPHPOverrides, change bool) bool {
	if change && in.MemoryMiB == nil && in.MaxExecutionSeconds == nil && in.UploadMaxSize == nil && in.PostMaxSize == nil &&
		in.MaxInputVars == nil && in.MaxFileUploads == nil {
		return false
	}
	valid := func(value *int, inherit, min, max int) bool {
		return value == nil || change && *value == inherit || *value >= min && *value <= max
	}
	validSize := func(value *string) bool {
		if value == nil || change && *value == "" {
			return true
		}
		size, ok := ParseOpenLiteSpeedPHPSize(*value)
		return ok && (!change || size <= 1<<30)
	}
	return valid(in.MemoryMiB, 0, 16, 4096) && valid(in.MaxExecutionSeconds, 0, 1, 600) &&
		validSize(in.UploadMaxSize) && validSize(in.PostMaxSize) &&
		valid(in.MaxInputVars, -1, 0, 100000) && valid(in.MaxFileUploads, -1, 0, 1024)
}

func (req OpenLiteSpeedPHPOverrides) Matches(actual OpenLiteSpeedPHPOverrides) bool {
	check := func(want, got *int, inherit int) bool {
		return want == nil || *want == inherit && got == nil || got != nil && *want == *got
	}
	checkSize := func(want, got *string) bool {
		return want == nil || *want == "" && got == nil || got != nil && *want == *got
	}
	return check(req.MemoryMiB, actual.MemoryMiB, 0) && check(req.MaxExecutionSeconds, actual.MaxExecutionSeconds, 0) &&
		checkSize(req.UploadMaxSize, actual.UploadMaxSize) && checkSize(req.PostMaxSize, actual.PostMaxSize) &&
		check(req.MaxInputVars, actual.MaxInputVars, -1) && check(req.MaxFileUploads, actual.MaxFileUploads, -1)
}

// PHP shorthand quantities can be given in bytes or with binary K, M, G units.
func ParseOpenLiteSpeedPHPSize(value string) (int64, bool) {
	if value == "" {
		return 0, false
	}
	var shift uint
	switch value[len(value)-1] {
	case 'K', 'k':
		shift = 10
	case 'M', 'm':
		shift = 20
	case 'G', 'g':
		shift = 30
	}
	if shift != 0 {
		value = value[:len(value)-1]
	}
	digits, err := strconv.ParseUint(value, 10, 63)
	if err != nil || strconv.FormatUint(digits, 10) != value || digits > (1<<50)>>shift {
		return 0, false
	}
	return int64(digits << shift), true
}

func (in OpenLiteSpeedPHPOverrides) ConsistentUploadLimits() bool {
	if in.UploadMaxSize == nil || in.PostMaxSize == nil {
		return true
	}
	upload, uploadOK := ParseOpenLiteSpeedPHPSize(*in.UploadMaxSize)
	post, postOK := ParseOpenLiteSpeedPHPSize(*in.PostMaxSize)
	return uploadOK && postOK && (upload == 0 || post == 0 || post > upload)
}
