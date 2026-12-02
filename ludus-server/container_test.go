package main

import (
	"io"
	ludusapi "ludusapi"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"gopkg.in/yaml.v2"
)

func TestSeedContainerInitialAdminFromEnvMatchesDatabaseSchema(t *testing.T) {
	tmp := t.TempDir()
	origInstallPath := ludusInstallPath
	ludusInstallPath = tmp
	t.Cleanup(func() { ludusInstallPath = origInstallPath })

	if err := os.MkdirAll(filepath.Join(tmp, "install"), 0700); err != nil {
		t.Fatalf("mkdir install: %v", err)
	}

	t.Setenv("LUDUS_ADMIN_USER_ID", "CA")
	t.Setenv("LUDUS_ADMIN_NAME", "Caleb Admin")
	t.Setenv("LUDUS_ADMIN_EMAIL", "")
	t.Setenv("LUDUS_ADMIN_PASSWORD", "SuperSecret123!")
	t.Setenv("LUDUS_ADMIN_PASSWORD_FILE", "")

	if err := seedContainerInitialAdminFromEnv(); err != nil {
		t.Fatalf("seedContainerInitialAdminFromEnv failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(tmp, "install", "initial-admin.yml"))
	if err != nil {
		t.Fatalf("read initial-admin.yml: %v", err)
	}

	// Must match ludus-api/database.go initialAdminYAML field tags (`userID`, not `user_id`)
	var parsed struct {
		Name     string `yaml:"name"`
		Email    string `yaml:"email"`
		UserID   string `yaml:"userID"`
		Password string `yaml:"password"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal initial-admin.yml: %v", err)
	}
	if parsed.UserID != "CA" || parsed.Name != "Caleb Admin" || parsed.Email != "ca@ludus.local" || parsed.Password != "SuperSecret123!" {
		t.Fatalf("unexpected initial-admin.yml payload: %+v (raw:\n%s)", parsed, string(raw))
	}
}

func TestProxyDialIgnoresSIGHUPFromSSHPassPTYClose(t *testing.T) {
	if os.Getenv("LUDUS_TEST_PROXY_DIAL_HELPER") == "1" {
		if err := runProxyDialCLI([]string{os.Getenv("LUDUS_TEST_TARGET_HOST"), os.Getenv("LUDUS_TEST_TARGET_PORT")}); err != nil {
			_, _ = os.Stderr.WriteString("HELPER_ERR: " + err.Error() + "\n")
			os.Exit(2)
		}
		os.Exit(0)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	tmp := t.TempDir()
	cfg := ludusapi.Configuration{EdgeStateDir: tmp}
	pki, err := ludusapi.EnsureControlPlanePKIForConfig(&cfg)
	if err != nil {
		t.Fatalf("generate test PKI: %v", err)
	}
	caPath := filepath.Join(tmp, "test-ca.crt")
	certPath := filepath.Join(tmp, "test-client.crt")
	keyPath := filepath.Join(tmp, "test-client.key")
	_ = os.WriteFile(caPath, pki.CACertPEM, 0600)
	_ = os.WriteFile(certPath, pki.ClientCertPEM, 0600)
	_ = os.WriteFile(keyPath, pki.ClientKeyPEM, 0600)

	cfgFile := filepath.Join(tmp, "config.yml")
	if err := os.WriteFile(cfgFile, []byte("edge_proxy_enabled: false\n"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyDialIgnoresSIGHUPFromSSHPassPTYClose$")
	cmd.Env = append(os.Environ(),
		"LUDUS_TEST_PROXY_DIAL_HELPER=1",
		"LUDUS_TEST_TARGET_HOST="+host,
		"LUDUS_TEST_TARGET_PORT="+port,
		"LUDUS_CONFIG_FILE="+cfgFile,
		"LUDUS_EDGE_PROXY_ADDR=127.0.0.1:18444",
		"LUDUS_EDGE_PROXY_CA_FILE="+caPath,
		"LUDUS_EDGE_PROXY_CERT_FILE="+certPath,
		"LUDUS_EDGE_PROXY_KEY_FILE="+keyPath,
	)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}

	// First round-trip ensures runProxyDialCLI has installed signal.Ignore(SIGHUP) and connected.
	if _, err := io.WriteString(stdin, "ping1\n"); err != nil {
		t.Fatalf("write ping1: %v", err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(stdout, buf); err != nil || string(buf) != "ping1\n" {
		t.Fatalf("expected ping1, got %q (err=%v)", string(buf), err)
	}

	// Deliver SIGHUP (simulating sshpass closing its controlling PTY master after ssh forks ControlPersist).
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal SIGHUP: %v", err)
	}

	// Tunnel must stay alive and forward subsequent multiplexed SSH frames until stdin closes.
	if _, err := io.WriteString(stdin, "ping2\n"); err != nil {
		t.Fatalf("write ping2 after SIGHUP: %v", err)
	}
	if _, err := io.ReadFull(stdout, buf); err != nil || string(buf) != "ping2\n" {
		t.Fatalf("expected ping2 after SIGHUP, got %q (err=%v)", string(buf), err)
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exited with error: %v", err)
	}
}

