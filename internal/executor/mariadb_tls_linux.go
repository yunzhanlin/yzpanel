//go:build linux

package executor

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"

	"golang.org/x/sys/unix"
)

const mariaDBTLSFile = "managed-tls.pem"

// MariaDB 11.4 otherwise generates an ephemeral RSA4096 key on every boot.
// Keep an instance-local P384 identity instead; never disable encryption or
// replace an existing key. Explicit administrator TLS configuration wins.
func mariaDBTLSStartupArgs(id string, gid int) ([]string, error) {
	if !core.ValidID(id) || gid < 0 || os.Geteuid() != 0 {
		return nil, errors.New("invalid MariaDB TLS startup identity")
	}
	return mariaDBTLSArgsAtMode(mariadbConfig(id), id, gid, false)
}

func mariaDBTLSArgsAt(cfg, id string, gid int) ([]string, error) {
	return mariaDBTLSArgsAtMode(cfg, id, gid, true)
}

// Preparation runs through the Root executor before starting a service. The
// daemon's original read-only /etc sandbox remains intact.
func PrepareMariaDBTLS(id string) (bool, error) {
	if os.Geteuid() != 0 {
		return false, errors.New("MariaDB TLS preparation requires root")
	}
	if _, err := readMariaDB(id); err != nil {
		return false, err
	}
	u, err := user.Lookup("panel-mariadb")
	if err != nil {
		return false, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return false, err
	}
	args, err := mariaDBTLSArgsAt(mariadbConfig(id), id, gid)
	return len(args) == 2, err
}

func mariaDBTLSArgsAtMode(cfg, id string, gid int, create bool) ([]string, error) {
	return mariaDBTLSArgsAtIdentity(cfg, id, gid, create, nil)
}

// An authenticated recovery identity is not interchangeable with a freshly
// generated certificate, even when both belong to the same instance ID.
func mariaDBTLSArgsAtIdentity(cfg, id string, gid int, create bool, source []byte) ([]string, error) {
	if !core.ValidID(id) || !filepath.IsAbs(cfg) || filepath.Clean(cfg) != cfg || gid < 0 || os.Geteuid() != 0 {
		return nil, errors.New("invalid MariaDB TLS configuration")
	}
	if source != nil {
		if len(source) > 16*1024 || validateMariaDBTLSIdentity(source, id, time.Now()) != nil {
			return nil, errors.New("invalid authenticated MariaDB TLS identity")
		}
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := openRootPathNoLinks(root, strings.TrimPrefix(cfg, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var ds unix.Stat_t
	if err = unix.Fstat(int(dir.Fd()), &ds); err != nil || ds.Uid != 0 || ds.Gid != uint32(gid) || ds.Mode&unix.S_IFMT != unix.S_IFDIR || ds.Mode&0022 != 0 {
		return nil, errors.New("MariaDB TLS directory ownership or permissions changed")
	}
	read := func(name string, mode uint32, limit int64) ([]byte, error) {
		fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if e != nil {
			return nil, e
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil || st.Uid != 0 || st.Gid != uint32(gid) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&07777 != mode || st.Size < 1 || st.Size > limit {
			return nil, errors.New("MariaDB TLS input type, ownership, mode or size changed")
		}
		raw, e := io.ReadAll(io.LimitReader(f, limit+1))
		var after unix.Stat_t
		if e != nil || unix.Fstat(fd, &after) != nil || int64(len(raw)) != st.Size || st.Dev != after.Dev || st.Ino != after.Ino || st.Mode != after.Mode || st.Uid != after.Uid || st.Gid != after.Gid || st.Nlink != after.Nlink || st.Mtim != after.Mtim || st.Ctim != after.Ctim || st.Size != after.Size {
			return nil, errors.New("MariaDB TLS input changed while reading")
		}
		return raw, nil
	}
	configuration, err := read("my.cnf", 0640, 16*1024)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(configuration), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		option := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(strings.SplitN(line, "=", 2)[0])), "_", "-")
		if strings.HasPrefix(option, "!include") || option == "ssl" || option == "skip-ssl" || option == "disable-ssl" || strings.HasPrefix(option, "ssl-") {
			if source != nil {
				return nil, errors.New("administrator TLS configuration conflicts with managed recovery identity")
			}
			return nil, nil
		}
	}
	if !create {
		raw, err := read(mariaDBTLSFile, 0640, 16*1024)
		if errors.Is(err, unix.ENOENT) {
			if source != nil {
				return nil, errors.New("authenticated MariaDB TLS identity is absent on target")
			}
			// An old instance can still use its upstream defaults until an
			// explicit start/restart or Root preparation creates the identity.
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if err = validateMariaDBTLSIdentity(raw, id, time.Now()); err != nil {
			return nil, err
		}
		if source != nil && !bytes.Equal(raw, source) {
			return nil, errors.New("target MariaDB TLS identity differs from authenticated source; refusing replacement")
		}
		path := filepath.Join(cfg, mariaDBTLSFile)
		return []string{"--ssl-cert=" + path, "--ssl-key=" + path}, nil
	}
	lockFD, err := unix.Openat(int(dir.Fd()), "managed-tls.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	defer unix.Close(lockFD)
	var ls unix.Stat_t
	if err = unix.Fstat(lockFD, &ls); err != nil || ls.Uid != 0 || ls.Mode&unix.S_IFMT != unix.S_IFREG || ls.Mode&07777 != 0600 || ls.Nlink != 1 || ls.Size != 0 {
		return nil, errors.New("invalid MariaDB TLS lock")
	}
	if err = unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.New("MariaDB TLS identity is being prepared")
	}
	defer unix.Flock(lockFD, unix.LOCK_UN)
	raw, err := read(mariaDBTLSFile, 0640, 16*1024)
	if errors.Is(err, unix.ENOENT) {
		if source == nil {
			raw, err = newMariaDBTLSIdentity(id, time.Now())
		} else {
			raw, err = append([]byte(nil), source...), nil
		}
		if err != nil {
			return nil, err
		}
		name := ".managed-tls-" + core.ID()
		fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			return nil, e
		}
		f := os.NewFile(uintptr(fd), name)
		defer unix.Unlinkat(int(dir.Fd()), name, 0)
		if e = f.Chown(0, gid); e == nil {
			e = f.Chmod(0640)
		}
		if e == nil {
			_, e = f.Write(raw)
		}
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return nil, e
		}
		if e = unix.Renameat2(int(dir.Fd()), name, int(dir.Fd()), mariaDBTLSFile, unix.RENAME_NOREPLACE); e != nil {
			return nil, e
		}
		if e = dir.Sync(); e != nil {
			return nil, errors.New("MariaDB TLS identity published but directory sync failed; inspect existing identity")
		}
		raw, err = read(mariaDBTLSFile, 0640, 16*1024)
	}
	if err != nil {
		return nil, err
	}
	if err = validateMariaDBTLSIdentity(raw, id, time.Now()); err != nil {
		return nil, err
	}
	if source != nil && !bytes.Equal(raw, source) {
		return nil, errors.New("target MariaDB TLS identity differs from authenticated source; refusing replacement")
	}
	path := filepath.Join(cfg, mariaDBTLSFile)
	return []string{"--ssl-cert=" + path, "--ssl-key=" + path}, nil
}

func newMariaDBTLSIdentity(id string, now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "panel-mariadb-" + id}, NotBefore: now.Add(-10 * time.Minute), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...), nil
}

func validateMariaDBTLSIdentity(raw []byte, id string, now time.Time) error {
	c, rest := pem.Decode(raw)
	k, tail := pem.Decode(rest)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----\n")) || !bytes.HasPrefix(rest, []byte("-----BEGIN PRIVATE KEY-----\n")) || c == nil || k == nil || c.Type != "CERTIFICATE" || k.Type != "PRIVATE KEY" || len(c.Headers) != 0 || len(k.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return errors.New("invalid existing MariaDB TLS identity; refusing replacement")
	}
	cert, err := x509.ParseCertificate(c.Bytes)
	if err != nil {
		return errors.New("invalid existing MariaDB TLS certificate")
	}
	private, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		return errors.New("invalid existing MariaDB TLS private key")
	}
	key, ok := private.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P384() || cert.Subject.CommonName != "panel-mariadb-"+id || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.IsCA || cert.VerifyHostname("127.0.0.1") != nil || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return errors.New("MariaDB TLS identity algorithm, instance or validity changed")
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(public, cert.RawSubjectPublicKeyInfo) {
		return errors.New("MariaDB TLS certificate and key mismatch")
	}
	return nil
}
