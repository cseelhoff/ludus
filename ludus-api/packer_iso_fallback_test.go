package ludusapi

import (
	"ludusapi/models"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pocketbase/pocketbase/core"
)

func TestPreparePackerHCL_BuiltInTemplates(t *testing.T) {
	templates := []struct {
		relPath      string
		expectedName string
	}{
		{"../ludus-server/packer/debian13/debian13.pkr.hcl", "debian-13-x64-server-template"},
		{"../ludus-server/packer/kali/kali.pkr.hcl", "kali-x64-desktop-template"},
		{"../ludus-server/packer/win2022-server-x64/win2022-server-x64.pkr.hcl", "win2022-server-x64-template"},
	}

	edgeOpts := packerEdgeProxyOptions{
		Enabled:      true,
		HTTPBindAddr: "127.0.0.1",
		HTTPIP:       "192.0.2.254",
		HTTPPort:     8350,
		SSHProxyHost: "127.0.0.1",
		SSHProxyPort: 1080,
	}

	for _, tc := range templates {
		src, err := os.ReadFile(tc.relPath)
		if err != nil {
			t.Fatalf("read %s: %v", tc.relPath, err)
		}

		// Built-in templates already declare http_bind_address / ssh_proxy_host (or winrm),
		// so with DisablePVEDownload=false they should not be rewritten.
		initialRes, err := preparePackerTemplateBytes(src, tc.relPath, packerStageOptions{
			DisablePVEDownload: false,
			EdgeProxy:          edgeOpts,
		})
		if err != nil {
			t.Fatalf("prepare initial %s: %v", tc.relPath, err)
		}
		if !initialRes.HasPVEDownload {
			t.Errorf("%s: expected HasPVEDownload=true", tc.relPath)
		}
		if initialRes.Changed {
			t.Errorf("%s: expected built-in template to remain unchanged when DisablePVEDownload=false", tc.relPath)
		}

		// With DisablePVEDownload=true, every iso_download_pve=true (including Windows additional_iso_files)
		// must become false and remain valid HCL parseable by Ludus.
		fallbackRes, err := preparePackerTemplateBytes(src, tc.relPath, packerStageOptions{
			DisablePVEDownload: true,
			EdgeProxy:          edgeOpts,
		})
		if err != nil {
			t.Fatalf("prepare fallback %s: %v", tc.relPath, err)
		}
		if !fallbackRes.Changed {
			t.Fatalf("%s: expected Changed=true when DisablePVEDownload=true", tc.relPath)
		}
		rewritten := string(fallbackRes.Content)
		if strings.Contains(rewritten, "iso_download_pve  = true") || strings.Contains(rewritten, "iso_download_pve = true") {
			t.Errorf("%s: still contains iso_download_pve = true:\n%s", tc.relPath, rewritten)
		}
		if !strings.Contains(rewritten, "iso_download_pve") {
			t.Errorf("%s: expected iso_download_pve = false to remain present", tc.relPath)
		}

		tmpFile := filepath.Join(t.TempDir(), filepath.Base(tc.relPath))
		if err := os.WriteFile(tmpFile, fallbackRes.Content, 0600); err != nil {
			t.Fatalf("write temp HCL: %v", err)
		}
		parsedName, err := extractTemplateNameFromHCL(tmpFile)
		if err != nil {
			t.Fatalf("extractTemplateNameFromHCL(%s): %v", tc.relPath, err)
		}
		if parsedName != tc.expectedName {
			t.Errorf("%s: got template name %q, want %q", tc.relPath, parsedName, tc.expectedName)
		}
	}
}

func TestPreparePackerHCL_ExternalSourceTemplates(t *testing.T) {
	externalDebian11 := `
variable "vm_name" {
  type    = string
  default = "debian-11-x64-server-template"
}

source "proxmox-iso" "debian11" {
  boot_command = [
    "<down><tab><wait>",
    "preseed/url=http://{{ .HTTPIP }}:{{ .HTTPPort }}/debian-11-preseed.cfg ",
    "<enter><wait>",
  ]
  http_directory = "${path.root}/http"
  http_interface = "${var.ludus_nat_interface}"
  http_port_min  = 8000
  http_port_max  = 9000

  boot_iso {
    type             = "ide"
    iso_url          = "https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso"
    iso_checksum     = "sha512:abc"
    iso_storage_pool = "${var.iso_storage_pool}"
    iso_download_pve = true
  }

  communicator = "ssh"
}
`
	edgeOpts := packerEdgeProxyOptions{
		Enabled:      true,
		HTTPBindAddr: "127.0.0.1",
		HTTPIP:       "192.0.2.254",
		HTTPPort:     8352,
		SSHProxyHost: "127.0.0.1",
		SSHProxyPort: 1080,
	}

	res, err := preparePackerTemplateBytes([]byte(externalDebian11), "debian11.pkr.hcl", packerStageOptions{
		DisablePVEDownload: true,
		EdgeProxy:          edgeOpts,
	})
	if err != nil {
		t.Fatalf("prepare external debian11: %v", err)
	}
	if !res.Changed || !res.HasPVEDownload {
		t.Fatalf("expected Changed=true and HasPVEDownload=true, got %+v", res)
	}

	got := string(res.Content)
	if strings.Contains(got, "http_interface") || strings.Contains(got, "http_ip") {
		t.Errorf("expected http_interface and unsupported http_ip to be absent, got:\n%s", got)
	}
	for _, wantSubstr := range []string{
		`iso_download_pve = false`,
		`preseed/url=http://192.0.2.254:{{ .HTTPPort }}/debian-11-preseed.cfg`,
		`http_bind_address = "127.0.0.1"`,
		`http_port_min  = 8352`,
		`http_port_max  = 8352`,
		`ssh_proxy_host    = "127.0.0.1"`,
		`ssh_proxy_port    = 1080`,
		`${path.cwd}/http`,
	} {
		if !strings.Contains(got, wantSubstr) {
			t.Errorf("missing %q in staged HCL:\n%s", wantSubstr, got)
		}
	}

	// External WinRM template should NOT receive ssh_proxy_host or http_bind_address when no http_directory exists.
	externalWin2019 := `
source "proxmox-iso" "win2019" {
  additional_iso_files {
    iso_url          = "https://virtio-win.ludus.cloud/virtio.iso"
    iso_download_pve = true
  }
  boot_iso {
    iso_url          = "https://software-static.download.prss.microsoft.com/win2019.iso"
    iso_download_pve = true
  }
  communicator = "winrm"
}
`
	winRes, err := preparePackerTemplateBytes([]byte(externalWin2019), "win2019.pkr.hcl", packerStageOptions{
		DisablePVEDownload: true,
		EdgeProxy:          edgeOpts,
	})
	if err != nil {
		t.Fatalf("prepare external win2019: %v", err)
	}
	winGot := string(winRes.Content)
	if strings.Contains(winGot, "ssh_proxy_host") || strings.Contains(winGot, "http_bind_address") {
		t.Errorf("unexpected SSH/HTTP edge injection on WinRM template:\n%s", winGot)
	}
	if strings.Count(winGot, "iso_download_pve = false") != 2 {
		t.Errorf("expected both boot_iso and additional_iso_files to have iso_download_pve = false:\n%s", winGot)
	}
}

func TestPreparePackerJSON_FallbackAndEdgeProxy(t *testing.T) {
	rawJSON := `{
  "builders": [
    {
      "type": "proxmox-iso",
      "boot_command": [
        "preseed/url=http://{{ .HTTPIP }}:{{ .HTTPPort }}/preseed.cfg "
      ],
      "http_directory": "http",
      "http_interface": "vmbr1000",
      "http_ip": "legacy",
      "iso_download_pve": true,
      "boot_iso": {
        "iso_url": "https://example.com/os.iso",
        "iso_download_pve": true
      },
      "additional_iso_files": [
        {
          "iso_url": "https://example.com/drivers.iso",
          "iso_download_pve": "true"
        }
      ]
    }
  ]
}`
	res, err := preparePackerTemplateBytes([]byte(rawJSON), "custom.pkr.json", packerStageOptions{
		DisablePVEDownload: true,
		EdgeProxy: packerEdgeProxyOptions{
			Enabled:      true,
			HTTPBindAddr: "127.0.0.1",
			HTTPIP:       "192.0.2.254",
			HTTPPort:     8355,
			SSHProxyHost: "127.0.0.1",
			SSHProxyPort: 1080,
		},
	})
	if err != nil {
		t.Fatalf("prepare JSON: %v", err)
	}
	if !res.Changed || !res.HasPVEDownload {
		t.Fatalf("expected Changed=true and HasPVEDownload=true")
	}
	got := string(res.Content)
	if strings.Contains(got, `"http_interface"`) || strings.Contains(got, `"http_ip"`) {
		t.Errorf("expected http_interface and http_ip removed in JSON:\n%s", got)
	}
	if !strings.Contains(got, `http://192.0.2.254:{{ .HTTPPort }}/preseed.cfg`) {
		t.Errorf("expected boot_command HTTPIP rewritten in JSON:\n%s", got)
	}
	if strings.Contains(got, `"iso_download_pve": true`) || strings.Contains(got, `"iso_download_pve": "true"`) {
		t.Errorf("expected all iso_download_pve fields set to false:\n%s", got)
	}
	if !strings.Contains(got, `"ssh_proxy_host": "127.0.0.1"`) || !strings.Contains(got, `"http_port_min": 8355`) {
		t.Errorf("expected edge proxy fields injected in JSON:\n%s", got)
	}
}

func TestStagePackerTemplateFile_IsolatedFromTemplateTree(t *testing.T) {
	templateDir := t.TempDir()
	origFile := filepath.Join(templateDir, "debian11.pkr.hcl")
	origContent := `
source "proxmox-iso" "debian11" {
  boot_iso {
    iso_url          = "https://example.com/debian.iso"
    iso_download_pve = true
  }
}
`
	if err := os.WriteFile(origFile, []byte(origContent), 0644); err != nil {
		t.Fatalf("write orig: %v", err)
	}

	stagedPath, cleanup, hasPVE, err := stagePackerTemplateFile(origFile, packerStageOptions{
		DisablePVEDownload: true,
	})
	if err != nil {
		t.Fatalf("stagePackerTemplateFile: %v", err)
	}
	if !hasPVE {
		t.Fatalf("expected hasPVE=true")
	}
	if filepath.Dir(stagedPath) == templateDir {
		t.Fatalf("staged file must not live inside templateDir where findFiles would discover it")
	}
	if filepath.Base(stagedPath) != "debian11.pkr.hcl" {
		t.Errorf("staged filename = %q, want debian11.pkr.hcl", filepath.Base(stagedPath))
	}

	diskOrig, _ := os.ReadFile(origFile)
	if string(diskOrig) != origContent {
		t.Errorf("original template file on disk was mutated")
	}

	stagedDir := filepath.Dir(stagedPath)
	cleanup()
	if _, statErr := os.Stat(stagedDir); !os.IsNotExist(statErr) {
		t.Errorf("expected staged temp dir %s to be removed by cleanup", stagedDir)
	}
}

func TestPVEISODownloadFailureClassificationAndCache(t *testing.T) {
	resetPVEDirectISODownloadCache()
	t.Cleanup(resetPVEDirectISODownloadCache)

	offlinePVELog := `
2026/04/18 16:49:44 packer-plugin-proxmox_v1.2.4_x5.0_linux_amd64 plugin: 2026/04/18 16:49:44 [INFO] - beginning download of https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso to node pve-prod-02
2026/04/18 16:54:13 packer-plugin-proxmox_v1.2.4_x5.0_linux_amd64 plugin: 2026/04/18 16:54:13 [ERROR] - failed to download iso from https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso: download failed:
Connecting to cdimage.debian.org (cdimage.debian.org)|2001:6b0:19::165|:443... failed: Network is unreachable.
Build 'proxmox-iso.debian11' errored after 4 minutes 29 seconds: failed to download ISO with all the provided URLs, attempted: https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso
`
	if !isPVEISODownloadFailure(offlinePVELog) {
		t.Errorf("expected offlinePVELog to match isPVEISODownloadFailure")
	}
	if !isPVENetworkUnreachableFailure(offlinePVELog) {
		t.Errorf("expected offlinePVELog to match isPVENetworkUnreachableFailure")
	}

	notFoundLog := `
[ERROR] - failed to download iso from https://example.com/missing.iso: download failed: ERROR 404: Not Found.
Build 'proxmox-iso.custom' errored: failed to download ISO with all the provided URLs
`
	if !isPVEISODownloadFailure(notFoundLog) {
		t.Errorf("expected 404 log to match isPVEISODownloadFailure")
	}
	if isPVENetworkUnreachableFailure(notFoundLog) {
		t.Errorf("expected 404 log NOT to mark PVE network as unreachable")
	}

	sshTimeoutLog := `Build 'proxmox-iso.debian11' errored: Timeout waiting for SSH.`
	if isPVEISODownloadFailure(sshTimeoutLog) {
		t.Errorf("SSH timeout must not trigger ISO download fallback")
	}

	cfg := &Configuration{
		ProxmoxURL:  "https://10.0.20.12:8006",
		ProxmoxNode: "pve-prod-02",
	}
	if disabled, _ := shouldDisablePVEISODownloadUpFront(cfg); disabled {
		t.Errorf("expected initial shouldDisablePVEISODownloadUpFront=false")
	}

	markPVEDirectISODownloadUnavailable(cfg.ProxmoxURL, cfg.ProxmoxNode)
	if disabled, reason := shouldDisablePVEISODownloadUpFront(cfg); !disabled || !strings.Contains(reason, "pve-prod-02") {
		t.Errorf("expected cached node to disable PVE download up front, got disabled=%v reason=%q", disabled, reason)
	}

	resetPVEDirectISODownloadCache()
	f := false
	cfg.PackerISODownloadPVE = &f
	if disabled, _ := shouldDisablePVEISODownloadUpFront(cfg); !disabled {
		t.Errorf("expected PackerISODownloadPVE=false to disable PVE download up front")
	}
}

func TestRewriteDebianCDImageURL_USMirror(t *testing.T) {
	t.Setenv("LUDUS_DEBIAN_ISO_MIRROR", "")

	cases := []struct {
		in      string
		want    string
		changed bool
	}{
		{
			in:      "https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso",
			want:    "https://mirror.math.princeton.edu/pub/debian-cd/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso",
			changed: true,
		},
		{
			in:      "https://cdimage.debian.org/cdimage/archive/12.1.0/amd64/iso-cd/debian-12.1.0-amd64-netinst.iso",
			want:    "https://mirror.math.princeton.edu/pub/debian-cd/12.1.0/amd64/iso-cd/debian-12.1.0-amd64-netinst.iso",
			changed: true,
		},
		{
			in:      "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.7.0-amd64-netinst.iso",
			want:    "https://mirror.math.princeton.edu/pub/debian-cd/13.7.0/amd64/iso-cd/debian-13.7.0-amd64-netinst.iso",
			changed: true,
		},
		{
			in:      "https://cdimage.debian.org/cdimage/archive/10.13.0/amd64/iso-cd/debian-10.13.0-amd64-netinst.iso",
			want:    "https://cdimage.debian.org/cdimage/archive/10.13.0/amd64/iso-cd/debian-10.13.0-amd64-netinst.iso",
			changed: false,
		},
	}

	for _, tc := range cases {
		got, ok := rewriteDebianCDImageURL(tc.in)
		if ok != tc.changed || got != tc.want {
			t.Errorf("rewriteDebianCDImageURL(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.changed)
		}
	}

	deb11HCL := `
variable "iso_url" {
  type    = string
  default = "https://cdimage.debian.org/cdimage/archive/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso"
}

source "proxmox-iso" "debian11" {
  boot_iso {
    iso_url          = "${var.iso_url}"
    iso_download_pve = true
  }
}
`
	res, err := preparePackerTemplateBytes([]byte(deb11HCL), "debian11.pkr.hcl", packerStageOptions{})
	if err != nil {
		t.Fatalf("prepare deb11HCL: %v", err)
	}
	if !res.Changed {
		t.Fatalf("expected Changed=true when rewriting variable iso_url default")
	}
	if !strings.Contains(string(res.Content), "https://mirror.math.princeton.edu/pub/debian-cd/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso") {
		t.Errorf("expected Princeton US mirror URL in staged HCL:\n%s", string(res.Content))
	}
}

func TestBuildVMFromTemplateWithPacker_AutoFallbackAndCachedFastPath(t *testing.T) {
	resetPVEDirectISODownloadCache()
	t.Cleanup(resetPVEDirectISODownloadCache)

	ConfigMu.Lock()
	origCfg := ServerConfiguration
	ConfigMu.Unlock()
	t.Cleanup(func() {
		ConfigMu.Lock()
		ServerConfiguration = origCfg
		ConfigMu.Unlock()
	})

	tmpRoot := t.TempDir()
	secretPath := filepath.Join(tmpRoot, "svc-token")
	if err := os.WriteFile(secretPath, []byte("test-token-secret\n"), 0400); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	ConfigMu.Lock()
	ServerConfiguration = Configuration{
		ContainerMode:         true,
		ProxmoxAuthMode:       ProxmoxAuthModeServiceToken,
		ProxmoxURL:            "https://10.0.20.12:8006",
		ProxmoxNode:           "pve-prod-02",
		ProxmoxInvalidCert:    true,
		ProxmoxVMStoragePool:  "vm-storage",
		ProxmoxVMStorageFormat: "raw",
		ProxmoxISOStoragePool: "fs-storage",
		ProxmoxAPITokenID:     "ludus-svc@pve!controller",
		ProxmoxAPITokenFile:   secretPath,
		LudusNATInterface:     "ludusnat",
		EdgeProxyEnabled:      false,
	}
	ConfigMu.Unlock()

	// Install a fake `packer` binary ahead of PATH that fails when iso_download_pve = true
	// (simulating pve-prod-02 having no direct internet access) and succeeds when
	// iso_download_pve = false (local download + Proxmox API upload).
	binDir := filepath.Join(tmpRoot, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	invocationsLog := filepath.Join(tmpRoot, "invocations.log")
	fakePacker := filepath.Join(binDir, "packer")
	fakePackerScript := `#!/usr/bin/env bash
set -euo pipefail
pkr_file="${!#}"
if grep -q 'iso_download_pve *= *true' "$pkr_file"; then
  echo "attempt:pve_true:$pkr_file" >> "` + invocationsLog + `"
  echo "2026/04/18 16:49:44 [INFO] - beginning download of https://cdimage.debian.org/debian.iso to node pve-prod-02" >&2
  echo "2026/04/18 16:54:13 [ERROR] - failed to download iso from https://cdimage.debian.org/debian.iso: download failed: Connecting to cdimage.debian.org ... failed: Network is unreachable." >&2
  echo "Build 'proxmox-iso.debian11' errored: failed to download ISO with all the provided URLs"
  exit 1
fi
echo "attempt:pve_false:$pkr_file" >> "` + invocationsLog + `"
echo "==> proxmox-iso.debian11: Downloading ISO locally and uploading to Proxmox via API..."
echo "Build 'proxmox-iso.debian11' finished."
exit 0
`
	if err := os.WriteFile(fakePacker, []byte(fakePackerScript), 0755); err != nil {
		t.Fatalf("write fake packer: %v", err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	templateDir := filepath.Join(tmpRoot, "debian11")
	if err := os.MkdirAll(templateDir, 0755); err != nil {
		t.Fatalf("mkdir templateDir: %v", err)
	}
	templateFile := filepath.Join(templateDir, "debian11.pkr.hcl")
	if err := os.WriteFile(templateFile, []byte(`
source "proxmox-iso" "debian11" {
  boot_iso {
    iso_url          = "https://cdimage.debian.org/debian.iso"
    iso_download_pve = true
  }
}
`), 0644); err != nil {
		t.Fatalf("write template: %v", err)
	}

	col := core.NewBaseCollection("users")
	rec := core.NewRecord(col)
	rec.Set("userID", "CA")
	rec.Set("proxmoxUsername", "caleb")
	rec.Set("proxmoxRealm", "pve")
	user := &models.User{}
	user.SetProxyRecord(rec)

	logFile1 := filepath.Join(tmpRoot, "build1.log")
	if err := buildVMFromTemplateWithPacker(user, templateFile, "debian-11-x64-server-template", true, logFile1); err != nil {
		t.Fatalf("first build should succeed via fallback, got error: %v", err)
	}

	log1Bytes, err := os.ReadFile(logFile1)
	if err != nil {
		t.Fatalf("read logFile1: %v", err)
	}
	log1 := string(log1Bytes)
	for _, expected := range []string{
		"failed to download ISO with all the provided URLs",
		"[Ludus] Proxmox node pve-prod-02 could not download the ISO directly.",
		"Downloading ISO locally and uploading to Proxmox via API",
		"=> Build complete!",
	} {
		if !strings.Contains(log1, expected) {
			t.Errorf("build1.log missing %q:\n%s", expected, log1)
		}
	}

	// Second build on the same Proxmox node should skip straight to iso_download_pve=false (1 invocation total).
	logFile2 := filepath.Join(tmpRoot, "build2.log")
	if err := buildVMFromTemplateWithPacker(user, templateFile, "debian-11-x64-server-template", true, logFile2); err != nil {
		t.Fatalf("second build failed: %v", err)
	}

	invBytes, err := os.ReadFile(invocationsLog)
	if err != nil {
		t.Fatalf("read invocations: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(invBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 total packer invocations (pve_true -> pve_false on build1, then pve_false immediately on build2), got %d:\n%s", len(lines), string(invBytes))
	}
	if !strings.HasPrefix(lines[0], "attempt:pve_true:") ||
		!strings.HasPrefix(lines[1], "attempt:pve_false:") ||
		!strings.HasPrefix(lines[2], "attempt:pve_false:") {
		t.Errorf("unexpected invocation sequence:\n%s", string(invBytes))
	}
}

func TestStagePackerTemplateFile_ArchivedDebianSecurityHost(t *testing.T) {
	deb11Dir := t.TempDir()
	httpDir := filepath.Join(deb11Dir, "http")
	if err := os.MkdirAll(httpDir, 0755); err != nil {
		t.Fatalf("mkdir http: %v", err)
	}
	origPreseed := "#d-i apt-setup/security_host string security.debian.org\nd-i mirror/http/hostname string deb.debian.org\n"
	preseedPath := filepath.Join(httpDir, "debian-11-preseed.cfg")
	if err := os.WriteFile(preseedPath, []byte(origPreseed), 0644); err != nil {
		t.Fatalf("write preseed: %v", err)
	}
	pkrPath := filepath.Join(deb11Dir, "debian11.pkr.hcl")
	pkrContent := `
source "proxmox-iso" "debian11" {
  http_directory = "http"
  boot_iso {
    iso_url          = "https://mirror.math.princeton.edu/pub/debian-cd/11.7.0/amd64/iso-cd/debian-11.7.0-amd64-netinst.iso"
    iso_download_pve = false
  }
}
`
	if err := os.WriteFile(pkrPath, []byte(pkrContent), 0644); err != nil {
		t.Fatalf("write pkr: %v", err)
	}

	stagedPath, cleanup, _, err := stagePackerTemplateFile(pkrPath, packerStageOptions{})
	if err != nil {
		t.Fatalf("stagePackerTemplateFile: %v", err)
	}
	defer cleanup()

	if stagedPath == pkrPath {
		t.Fatalf("expected archived Debian 11 template with commented security_host to be staged")
	}

	stagedDir := filepath.Dir(stagedPath)
	stagedPkr, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatalf("read staged pkr: %v", err)
	}
	expectedHTTPDir := filepath.Join(stagedDir, "http")
	if !strings.Contains(string(stagedPkr), expectedHTTPDir) {
		t.Errorf("expected staged http_directory = %q, got:\n%s", expectedHTTPDir, string(stagedPkr))
	}

	stagedPreseed, err := os.ReadFile(filepath.Join(expectedHTTPDir, "debian-11-preseed.cfg"))
	if err != nil {
		t.Fatalf("read staged preseed: %v", err)
	}
	if !strings.Contains(string(stagedPreseed), "d-i apt-setup/security_host string archive.debian.org") {
		t.Errorf("expected staged preseed to set archive.debian.org security_host:\n%s", string(stagedPreseed))
	}

	diskPreseed, _ := os.ReadFile(preseedPath)
	if string(diskPreseed) != origPreseed {
		t.Errorf("original preseed on disk was mutated")
	}

	// Debian 12 must NOT rewrite security_host.
	deb12Dir := t.TempDir()
	deb12HTTP := filepath.Join(deb12Dir, "http")
	_ = os.MkdirAll(deb12HTTP, 0755)
	_ = os.WriteFile(filepath.Join(deb12HTTP, "debian-12-preseed.cfg"), []byte(origPreseed), 0644)
	deb12Pkr := filepath.Join(deb12Dir, "debian12.pkr.hcl")
	_ = os.WriteFile(deb12Pkr, []byte(`
source "proxmox-iso" "debian12" {
  http_directory = "http"
  boot_iso {
    iso_url          = "https://mirror.math.princeton.edu/pub/debian-cd/12.1.0/amd64/iso-cd/debian-12.1.0-amd64-netinst.iso"
    iso_download_pve = false
  }
}
`), 0644)
	staged12, cleanup12, _, err := stagePackerTemplateFile(deb12Pkr, packerStageOptions{})
	if err != nil {
		t.Fatalf("stage deb12: %v", err)
	}
	defer cleanup12()
	if staged12 != deb12Pkr {
		t.Errorf("expected Debian 12 template not to stage archived security_host, got %s", staged12)
	}
}

