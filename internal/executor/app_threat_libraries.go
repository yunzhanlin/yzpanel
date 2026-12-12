package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"regexp"
	"strconv"
	"strings"
)

// Only these reviewed event library cohorts are private. The libc and loader
// remain the host's maintained native ABI.
type threatIDSEventLibrary struct{ SONAME, FilePattern string }

var threatIDSEventLibraries = map[string]threatIDSEventLibrary{
	"libevent-2.1-7t64":          {"libevent-2.1.so.7", `^libevent-2\.1\.so\.7\.[0-9.]+$`},
	"libevent-core-2.1-7t64":     {"libevent_core-2.1.so.7", `^libevent_core-2\.1\.so\.7\.[0-9.]+$`},
	"libevent-pthreads-2.1-7t64": {"libevent_pthreads-2.1.so.7", `^libevent_pthreads-2\.1\.so\.7\.[0-9.]+$`},
}

var threatIDSJammyEventLibraries = map[string]threatIDSEventLibrary{
	"libevent-2.1-7":          threatIDSEventLibraries["libevent-2.1-7t64"],
	"libevent-core-2.1-7":     threatIDSEventLibraries["libevent-core-2.1-7t64"],
	"libevent-pthreads-2.1-7": threatIDSEventLibraries["libevent-pthreads-2.1-7t64"],
}

type threatIDSEventABI struct {
	suite, libc, eventPackage, corePackage, threadsPackage string
	libraries                                              map[string]threatIDSEventLibrary
}

func threatIDSEventLibraryABI(platform, arch string) (threatIDSEventABI, bool) {
	switch {
	case platform == "ubuntu-24.04" && (arch == "amd64" || arch == "arm64"):
		return threatIDSEventABI{"noble", "2.38", "libevent-2.1-7t64", "libevent-core-2.1-7t64", "libevent-pthreads-2.1-7t64", threatIDSEventLibraries}, true
	case platform == "ubuntu-22.04" && arch == "amd64":
		return threatIDSEventABI{"jammy", "2.33", "libevent-2.1-7", "libevent-core-2.1-7", "libevent-pthreads-2.1-7", threatIDSJammyEventLibraries}, true
	default:
		return threatIDSEventABI{}, false
	}
}

func (abi threatIDSEventABI) suites() []string {
	return []string{abi.suite, abi.suite + "-updates", abi.suite + "-security"}
}

func threatIDSEventLibraryPackage(name string) (threatIDSEventLibrary, bool) {
	if spec, ok := threatIDSEventLibraries[name]; ok {
		return spec, true
	}
	spec, ok := threatIDSJammyEventLibraries[name]
	return spec, ok
}

type threatIDSLibraryBundle struct {
	URL      string                      `json:"repository_url"`
	KeySHA   string                      `json:"key_sha256"`
	Catalogs map[string]string           `json:"signed_catalogs"`
	Packages map[string]threatIDSLibrary `json:"packages"`
}

type threatIDSLibrary struct {
	Package     threatIDSPackage `json:"package"`
	MetadataSHA string           `json:"metadata_sha256"`
	File        string           `json:"selected_regular_file"`
}

var threatIDSLibraryVersion = regexp.MustCompile(`^2\.1\.12-stable-[0-9]+ubuntu[0-9]+(\.[0-9]+)?$`)

func threatIDSLibraryURL(arch string) (string, error) {
	switch arch {
	case "arm64":
		return "https://ports.ubuntu.com/ubuntu-ports", nil
	case "amd64":
		return "https://archive.ubuntu.com/ubuntu", nil
	}
	return "", errors.New("IDS 私有库架构未审核")
}

func parseThreatIDSLibraryMetadata(name, version, arch, data string) (threatIDSPackage, error) {
	var result threatIDSPackage
	if _, ok := threatIDSEventLibraryPackage(name); !ok || !threatIDSLibraryVersion.MatchString(version) || arch != "amd64" && arch != "arm64" || len(data) > 128<<10 {
		return result, errors.New("IDS 私有库元数据不属于已审核 ABI")
	}
	for _, paragraph := range strings.Split(strings.TrimSpace(data), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(paragraph, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			key, value, ok := strings.Cut(line, ":")
			_, duplicate := fields[key]
			if !ok || duplicate {
				return result, errors.New("IDS 私有库元数据结构重复或无效")
			}
			fields[key] = strings.TrimSpace(value)
		}
		if fields["Package"] != name || fields["Version"] != version || fields["Architecture"] != arch {
			continue
		}
		size, err := strconv.ParseInt(fields["Size"], 10, 64)
		filename := "pool/main/libe/libevent/" + name + "_" + version + "_" + arch + ".deb"
		if err != nil || size < 1024 || size > 8<<20 || !threatPackageSHA.MatchString(fields["SHA256"]) || fields["Filename"] != filename {
			return result, errors.New("IDS 私有库包摘要、大小或固定路径不符")
		}
		p := threatIDSPackage{name, version, arch, fields["SHA256"], size, fields["Depends"], filename}
		if result.Name != "" && result != p {
			return result, errors.New("IDS 同版本私有库目录元数据冲突")
		}
		result = p
	}
	if result.Name == "" {
		return result, errors.New("IDS 缺少匹配私有库目录元数据")
	}
	return result, nil
}

func threatIDSRuntimePrefix(p threatIDSPackage, libraries *threatIDSLibraryBundle) string {
	if libraries == nil {
		return threatIDSPackagePrefixPortable(p)
	}
	encoded, _ := json.Marshal(struct {
		Package   threatIDSPackage
		Libraries *threatIDSLibraryBundle
	}{p, libraries})
	return "apt-" + core.Hash(string(encoded))[:16]
}

func threatIDSPackagePrefixPortable(p threatIDSPackage) string {
	encoded, _ := json.Marshal(p)
	return "apt-" + core.Hash(string(encoded))[:16]
}

func validateThreatIDSLibraryBundle(platform, arch string, bundle *threatIDSLibraryBundle, files map[string]string) error {
	abi, supported := threatIDSEventLibraryABI(platform, arch)
	url, err := threatIDSLibraryURL(arch)
	if err != nil || !supported || bundle == nil || bundle.URL != url || !threatPackageSHA.MatchString(bundle.KeySHA) || len(bundle.Catalogs) != 3 || len(bundle.Packages) != 3 || len(files) != 9 {
		return errors.New("IDS 私有库来源集合与已审核的 Ubuntu ABI 不符")
	}
	for _, suite := range abi.suites() {
		if !threatPackageSHA.MatchString(bundle.Catalogs[suite]) {
			return errors.New("IDS 私有库缺少完整官方签名目录身份")
		}
	}
	version := ""
	for name, spec := range abi.libraries {
		lib, ok := bundle.Packages[name]
		p := lib.Package
		if !ok || p.Name != name || p.Architecture != arch || !threatIDSLibraryVersion.MatchString(p.Version) || !threatPackageSHA.MatchString(p.SHA256) || !threatPackageSHA.MatchString(lib.MetadataSHA) || p.Size < 1024 || p.Size > 8<<20 || p.Filename != "pool/main/libe/libevent/"+name+"_"+p.Version+"_"+arch+".deb" || !regexp.MustCompile(spec.FilePattern).MatchString(lib.File) || version != "" && version != p.Version {
			return errors.New("IDS 私有库版本、包身份或普通文件选择不一致")
		}
		version = p.Version
		if name == abi.threadsPackage {
			if p.Depends != "libc6 (>= 2.34), "+abi.corePackage+" (= "+p.Version+")" {
				return errors.New("IDS 私有线程库依赖不属于已审核闭包")
			}
		} else if p.Depends != "libc6 (>= "+abi.libc+")" {
			return errors.New("IDS 私有事件库依赖不属于已审核闭包")
		}
		for _, file := range []string{"libraries/" + spec.SONAME, "licenses/" + name + "-copyright.txt"} {
			if !threatPackageSHA.MatchString(files[file]) {
				return errors.New("IDS 私有库或完整许可文件缺少摘要")
			}
		}
	}
	return nil
}

func threatIDSHostLibraryDependencies(raw string, isolated bool) string {
	if !isolated {
		return raw
	}
	entries := []string{}
	for _, entry := range strings.Split(raw, ",") {
		fields := strings.Fields(entry)
		if len(fields) > 0 {
			if _, private := threatIDSEventLibraryPackage(fields[0]); private {
				continue
			}
		}
		entries = append(entries, strings.TrimSpace(entry))
	}
	return strings.Join(entries, ", ")
}
