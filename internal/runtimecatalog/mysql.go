package runtimecatalog

import "runtime"

// The official MySQL archives were verified against detached signatures from
// MySQL Release Engineering, fingerprint BCA43417C3B485DD128EC6D4B7B3B788A8D3785C.
func MySQLForArch(arch string) []Release {
	switch arch {
	case "arm64":
		return []Release{
			{"mysql-8.4.13.1", "mysql", "8.4.13.1", "8.4", "lts", "https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.1-linux-glibc2.28-aarch64.tar.xz", "ac92df293a881d88e01402e16a1d512cde8f22fbb087ecf2a2a610355e04dc03", "MySQL 官方二进制 · PGP 签名核对 · 2026-11-24 安全修订"},
			{"mysql-8.4.13", "mysql", "8.4.13", "8.4", "lts", "https://dev.mysql.com/get/Downloads/MySQL-8.4/mysql-8.4.13-linux-glibc2.28-aarch64.tar.xz", "6531bb50f64c986a2abdab6b647cbd553e8740b3e5d3867f5415e33568879fc9", "MySQL 官方二进制 · PGP 签名核对"},
			{"mysql-8.4.11", "mysql", "8.4.11", "8.4", "lts", "https://dev.mysql.com/get/Downloads/MySQL-8.4/mysql-8.4.11-linux-glibc2.28-aarch64.tar.xz", "04b2f9791d314167a9eb83abcb476f45a7cd9e4aa88fa7a638cba40d1bc2a109", "MySQL 官方二进制 · PGP 签名核对"},
			{"mysql-8.0.46", "mysql", "8.0.46", "8.0", "eol", "https://dev.mysql.com/get/Downloads/MySQL-8.0/mysql-8.0.46-linux-glibc2.28-aarch64.tar.xz", "49cda0de886b021df1c2e3e382164ca3c61e93e7e5c4ee90849e13862e30dd7f", "MySQL 官方二进制 · PGP 签名核对"},
		}
	case "amd64":
		return []Release{
			{"mysql-8.4.13.1", "mysql", "8.4.13.1", "8.4", "lts", "https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.1-linux-glibc2.28-x86_64-minimal.tar.xz", "88a70ec3dd9b55a79c0767b352022de95ff9b6ba7db439b6a7577544b4dce160", "MySQL 官方二进制 · PGP 签名核对 · 2026-11-24 安全修订"},
			{"mysql-8.4.13", "mysql", "8.4.13", "8.4", "lts", "https://dev.mysql.com/get/Downloads/MySQL-8.4/mysql-8.4.13-linux-glibc2.28-x86_64-minimal.tar.xz", "5dfbb764f731df40ef9e4f5d69aed32bdac8ba1af20bd96b7d40a942d83d4ed2", "MySQL 官方二进制 · PGP 签名核对"},
			{"mysql-8.4.11", "mysql", "8.4.11", "8.4", "lts", "https://dev.mysql.com/get/Downloads/MySQL-8.4/mysql-8.4.11-linux-glibc2.28-x86_64-minimal.tar.xz", "383f54e124d5f325d67f0c6912a8f96814eedc761a17ea30112e52fa4cc6b143", "MySQL 官方二进制 · PGP 签名核对"},
			{"mysql-8.0.46", "mysql", "8.0.46", "8.0", "eol", "https://dev.mysql.com/get/Downloads/MySQL-8.0/mysql-8.0.46-linux-glibc2.28-x86_64.tar.xz", "0fcdb2e88b5bb151118420745070a34621463dd85a50e1eacd7c3aa1b9d1f4a2", "MySQL 官方二进制 · PGP 签名核对"},
		}
	}
	return nil
}
func MySQL() []Release { return MySQLForArch(runtime.GOARCH) }

// Oracle kept the original server and tool version labels in the critical
// patch distribution. The exact archive and programs are pinned separately.
const MySQLNovemberPatchVersion = "8.4.13.1"

func MySQLReportedVersion(releaseVersion string) string {
	if releaseVersion == MySQLNovemberPatchVersion {
		return "8.4.13"
	}
	return releaseVersion
}

type MySQLPatchProgram struct {
	Bytes  int64
	SHA256 string
}

var mysqlNovemberPatchPrograms = map[string]map[string]MySQLPatchProgram{
	"arm64": {
		"mysql":     {Bytes: 15644136, SHA256: "8bf006f0716c1bac1d039d2decc55a878d52a1778b7bddfb7d679defaba79aef"},
		"mysqld":    {Bytes: 449170912, SHA256: "f27e99cc0e0b78196667cb7f8dd1b6bc7fd7dbf182720f6604a93cffa7ec4c85"},
		"mysqldump": {Bytes: 14619200, SHA256: "998e8a9b4b0a28db593874d094d17dad39052e9d068d1916b7961537f8bdc2e7"},
	},
	"amd64": {
		"mysql":     {Bytes: 8242016, SHA256: "a205f07092eecf8ca30f9c9eba09b3d89636340166d15edf222e3d8286eaf9ae"},
		"mysqld":    {Bytes: 76111408, SHA256: "6cc3cd2378b3044382ff0602d39f1701ed847b4fdba2730d42a976245e43b61d"},
		"mysqldump": {Bytes: 7944984, SHA256: "3d8fb6fff84d2e9f843c042b4e4f047489252b56c3fbed622c49a2e85a242dd6"},
	},
}

func MySQLNovemberPatchProgram(arch, program string) MySQLPatchProgram {
	return mysqlNovemberPatchPrograms[arch][program]
}

func IsMySQL84MigrationTarget(id string) bool {
	r, found := Find(id)
	return found && r.Family == "mysql" && r.Series == "8.4"
}

// SupportsMySQLMigration applies the same release policy to the store and worker.
func SupportsMySQLMigration(source, target string) bool {
	switch source {
	case "mysql-8.0.46":
		return IsMySQL84MigrationTarget(target)
	case "mysql-8.4.11", "mysql-8.4.13":
		return target == "mysql-"+MySQLNovemberPatchVersion && IsMySQL84MigrationTarget(target)
	default:
		return false
	}
}

// MySQLMigrationTargets describes the reviewed paths for the database UI.
func MySQLMigrationTargets() map[string][]string {
	releases := MySQL()
	targets := make(map[string][]string)
	for _, source := range releases {
		for _, target := range releases {
			if SupportsMySQLMigration(source.ID, target.ID) {
				targets[source.ID] = append(targets[source.ID], target.ID)
			}
		}
	}
	return targets
}
