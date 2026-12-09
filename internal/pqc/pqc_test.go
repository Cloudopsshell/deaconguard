package pqc

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func TestVersions(t *testing.T) {
	ssh, ok := OpenSSHVersion("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024")
	if !ok || ssh != (Version{9, 6, 0}) || OpenSSHSupport(ssh) != "ntru" {
		t.Errorf("ssh = %v", ssh)
	}
	ssl, ok := OpenSSLVersion("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)")
	if !ok || ssl.String() != "3.0.13" || OpenSSLHasMLKEM(ssl) {
		t.Errorf("ssl = %v", ssl)
	}
	for version, want := range map[string]string{"3.5.9-r0": "3.5.9", "1:3.2.2-6.el9": "3.2.2", "3.0.13-0ubuntu3.5": "3.0.13", "9.6p1-3ubuntu13": "9.6"} {
		if got, ok := PackageVersion(version); !ok || got.String() != want {
			t.Errorf("%s = %v", version, got)
		}
	}
	for version, want := range map[string]string{"10.0": "mlkem", "9.9": "mlkem", "9.0": "ntru", "8.9": "ntru", "8.4": "", "7.4": ""} {
		v, _ := PackageVersion(version)
		if got := OpenSSHSupport(v); got != want {
			t.Errorf("%s: %q", version, got)
		}
	}
	if len(HybridSSH(OpenSSHDefault(Version{8, 9, 0}))) != 0 || len(HybridSSH(OpenSSHDefault(Version{9, 2, 0}))) == 0 {
		t.Error("defaults")
	}
}

// kexServer answers like an SSH server: a line, its banner, then a
// KEXINIT packet with the given methods.
type kexServer struct {
	io.Reader
	written bytes.Buffer
}

func (s *kexServer) Write(p []byte) (int, error) { return s.written.Write(p) }

func packet(kex, hostKeys string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(20)
	payload.Write(make([]byte, 16))
	for _, list := range []string{kex, hostKeys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		binary.Write(&payload, binary.BigEndian, uint32(len(list)))
		payload.WriteString(list)
	}
	payload.Write([]byte{0, 0, 0, 0, 0})
	padding := 8 - (payload.Len()+5)%8 + 4
	var out bytes.Buffer
	binary.Write(&out, binary.BigEndian, uint32(payload.Len()+padding+1))
	out.WriteByte(byte(padding))
	out.Write(payload.Bytes())
	out.Write(make([]byte, padding))
	return out.Bytes()
}

func TestReadKexInit(t *testing.T) {
	data := append([]byte("hello\r\nSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"), packet("curve25519-sha256,diffie-hellman-group14-sha256", "rsa-sha2-512,ssh-ed25519")...)
	server := &kexServer{Reader: bytes.NewReader(data)}
	init, err := ReadKexInit(server, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if init.Banner != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" || strings.Join(init.Kex, ",") != "curve25519-sha256,diffie-hellman-group14-sha256" || len(init.HostKeys) != 2 {
		t.Errorf("%+v", init)
	}
	if !strings.HasPrefix(server.written.String(), "SSH-2.0-DeaconGuard\r\n") || server.written.Len() != len("SSH-2.0-DeaconGuard\r\n") {
		t.Errorf("sent %q", server.written.String())
	}
	if len(HybridSSH(init.Kex)) != 0 {
		t.Error("no hybrid expected")
	}
	// Malformed and short messages are errors, not panics.
	for _, bad := range [][]byte{[]byte("SSH-2.0-x\r\n\x00\x00\x00\x05\x01"), []byte("SSH-2.0-x\r\n\xff\xff\xff\xff\x04"), []byte("no banner")} {
		if _, err := ReadKexInit(&kexServer{Reader: bytes.NewReader(bad)}, nil, 0); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
