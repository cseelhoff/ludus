package ludusapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

const defaultDebianUSISOMirror = "https://mirror.math.princeton.edu/pub/debian-cd"

var (
	packerBootCmdHTTPIPPattern = regexp.MustCompile(`\{\{\s*\.HTTPIP\s*\}\}`)
	debianCDImageURLPattern    = regexp.MustCompile(`https?://cdimage\.debian\.org/[^\s"']+`)
	debianISOFilenameVerRegex  = regexp.MustCompile(`debian-(?:live-|edu-|mac-)?([0-9]+\.[0-9]+\.[0-9]+)-`)
)

func activeDebianISOMirror() string {
	if raw := strings.TrimSpace(os.Getenv("LUDUS_DEBIAN_ISO_MIRROR")); raw != "" {
		if strings.EqualFold(raw, "off") || strings.EqualFold(raw, "false") || strings.EqualFold(raw, "none") {
			return ""
		}
		return strings.TrimRight(raw, "/")
	}
	return defaultDebianUSISOMirror
}

func isPrincetonSupportedDebianVersion(ver string) bool {
	clean := strings.TrimSuffix(strings.TrimSpace(ver), "-live")
	parts := strings.Split(clean, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major >= 12 || (major == 11 && minor >= 2)
}

// hasArchivedDebianSecurityISO reports whether a Packer template references a
// Debian <= 11 ISO whose `-security` pool moved from `security.debian.org` to
// `archive.debian.org` after Bullseye/Buster LTS end-of-life.
func hasArchivedDebianSecurityISO(src []byte) bool {
	for _, m := range debianISOFilenameVerRegex.FindAllSubmatch(src, -1) {
		if len(m) < 2 {
			continue
		}
		parts := strings.Split(string(m[1]), ".")
		if len(parts) < 1 {
			continue
		}
		if major, err := strconv.Atoi(parts[0]); err == nil && major > 0 && major <= 11 {
			return true
		}
	}
	return false
}

func preseedHasActiveSecurityHost(content []byte) bool {
	for _, line := range strings.Split(string(content), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "apt-setup/security_host") {
			return true
		}
	}
	return false
}

func stageArchivedDebianHTTPDir(origDir, stageDir string) (string, error) {
	origHTTP := filepath.Join(origDir, "http")
	entries, err := os.ReadDir(origHTTP)
	if err != nil {
		return "", nil
	}

	needsPatch := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.Contains(strings.ToLower(entry.Name()), "preseed") {
			continue
		}
		data, rErr := os.ReadFile(filepath.Join(origHTTP, entry.Name()))
		if rErr == nil && !preseedHasActiveSecurityHost(data) {
			needsPatch = true
			break
		}
	}
	if !needsPatch {
		return "", nil
	}

	stagedHTTP := filepath.Join(stageDir, "http")
	if err := os.MkdirAll(stagedHTTP, 0700); err != nil {
		return "", err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(origHTTP, entry.Name())
		dstPath := filepath.Join(stagedHTTP, entry.Name())
		if entry.IsDir() {
			_ = os.Symlink(srcPath, dstPath)
			continue
		}
		data, rErr := os.ReadFile(srcPath)
		if rErr != nil {
			return "", rErr
		}
		if strings.Contains(strings.ToLower(entry.Name()), "preseed") && !preseedHasActiveSecurityHost(data) {
			if len(data) > 0 && data[len(data)-1] != '\n' {
				data = append(data, '\n')
			}
			data = append(data, []byte("d-i apt-setup/security_host string archive.debian.org\n")...)
		}
		if wErr := os.WriteFile(dstPath, data, 0600); wErr != nil {
			return "", wErr
		}
	}
	return stagedHTTP, nil
}

// rewriteDebianCDImageURL rewrites Swedish `cdimage.debian.org` ISO URLs to a
// US mirror (`mirror.math.princeton.edu/pub/debian-cd` by default) for all
// mirrored Debian releases (11.2.0+, 12.x, 13.x+, and `current`).
func rewriteDebianCDImageURL(rawURL string) (string, bool) {
	mirrorBase := activeDebianISOMirror()
	if mirrorBase == "" {
		return rawURL, false
	}

	var rest string
	switch {
	case strings.HasPrefix(rawURL, "https://cdimage.debian.org/"):
		rest = strings.TrimPrefix(rawURL, "https://cdimage.debian.org/")
	case strings.HasPrefix(rawURL, "http://cdimage.debian.org/"):
		rest = strings.TrimPrefix(rawURL, "http://cdimage.debian.org/")
	default:
		return rawURL, false
	}

	switch {
	case strings.HasPrefix(rest, "cdimage/archive/"):
		sub := strings.TrimPrefix(rest, "cdimage/archive/")
		ver, tail, ok := strings.Cut(sub, "/")
		if !ok || !isPrincetonSupportedDebianVersion(ver) {
			return rawURL, false
		}
		return mirrorBase + "/" + ver + "/" + tail, true

	case strings.HasPrefix(rest, "debian-cd/"):
		sub := strings.TrimPrefix(rest, "debian-cd/")
		dir, tail, ok := strings.Cut(sub, "/")
		if ok && (dir == "current" || dir == "current-live") {
			if m := debianISOFilenameVerRegex.FindStringSubmatch(tail); len(m) == 2 && isPrincetonSupportedDebianVersion(m[1]) {
				if dir == "current-live" {
					dir = m[1] + "-live"
				} else {
					dir = m[1]
				}
				return mirrorBase + "/" + dir + "/" + tail, true
			}
		}
		return mirrorBase + "/" + sub, true

	default:
		return rawURL, false
	}
}

func rewriteDebianURLsInString(s string) (string, bool) {
	changed := false
	rewritten := debianCDImageURLPattern.ReplaceAllStringFunc(s, func(match string) string {
		if repl, ok := rewriteDebianCDImageURL(match); ok {
			changed = true
			return repl
		}
		return match
	})
	return rewritten, changed
}

func rewriteHCLBodyDebianURLs(body *hclwrite.Body) bool {
	if body == nil {
		return false
	}
	changed := false
	for name, attr := range body.Attributes() {
		tokens := attr.Expr().BuildTokens(nil)
		attrChanged := false
		for _, tok := range tokens {
			if tok.Type == hclsyntax.TokenQuotedLit {
				if repl, ok := rewriteDebianURLsInString(string(tok.Bytes)); ok {
					tok.Bytes = []byte(repl)
					attrChanged = true
				}
			}
		}
		if attrChanged {
			body.SetAttributeRaw(name, tokens)
			changed = true
		}
	}
	for _, block := range body.Blocks() {
		if rewriteHCLBodyDebianURLs(block.Body()) {
			changed = true
		}
	}
	return changed
}

func rewriteJSONDebianURLs(v any) (any, bool) {
	switch typed := v.(type) {
	case string:
		return rewriteDebianURLsInString(typed)
	case map[string]any:
		changed := false
		for k, elem := range typed {
			if next, ok := rewriteJSONDebianURLs(elem); ok {
				typed[k] = next
				changed = true
			}
		}
		return typed, changed
	case []any:
		changed := false
		for i, elem := range typed {
			if next, ok := rewriteJSONDebianURLs(elem); ok {
				typed[i] = next
				changed = true
			}
		}
		return typed, changed
	default:
		return v, false
	}
}

// packerEdgeProxyOptions holds ludus-edge HTTP preseed and SSH SOCKS5 settings
// injected into external Packer templates that do not declare Ludus's
// EdgeProxyEnabled variables on their `source "proxmox-iso"` block.
type packerEdgeProxyOptions struct {
	Enabled      bool
	HTTPBindAddr string
	HTTPIP       string
	HTTPPort     uint16
	SSHProxyHost string
	SSHProxyPort int
}

// packerStageOptions controls build-time transformations applied to a staged
// copy of a `.pkr.hcl` or `.pkr.json` file without mutating the source template.
type packerStageOptions struct {
	DisablePVEDownload bool
	StagedHTTPDir      string
	EdgeProxy          packerEdgeProxyOptions
}

type packerStageResult struct {
	Content        []byte
	Changed        bool
	HasPVEDownload bool
}

var (
	pveISODownloadCacheMu               sync.RWMutex
	pveDirectISODownloadUnavailableNode = make(map[string]struct{})
)

func pveNodeCacheKey(proxmoxURL, proxmoxNode string) string {
	return strings.TrimRight(strings.TrimSpace(proxmoxURL), "/") + "|" + strings.TrimSpace(proxmoxNode)
}

func markPVEDirectISODownloadUnavailable(proxmoxURL, proxmoxNode string) {
	key := pveNodeCacheKey(proxmoxURL, proxmoxNode)
	if key == "|" {
		return
	}
	pveISODownloadCacheMu.Lock()
	pveDirectISODownloadUnavailableNode[key] = struct{}{}
	pveISODownloadCacheMu.Unlock()
}

func isPVEDirectISODownloadUnavailable(proxmoxURL, proxmoxNode string) bool {
	key := pveNodeCacheKey(proxmoxURL, proxmoxNode)
	if key == "|" {
		return false
	}
	pveISODownloadCacheMu.RLock()
	_, exists := pveDirectISODownloadUnavailableNode[key]
	pveISODownloadCacheMu.RUnlock()
	return exists
}

func resetPVEDirectISODownloadCache() {
	pveISODownloadCacheMu.Lock()
	clear(pveDirectISODownloadUnavailableNode)
	pveISODownloadCacheMu.Unlock()
}

// shouldDisablePVEISODownloadUpFront returns true when Ludus already knows
// `iso_download_pve` should be disabled before running Packer (either from
// explicit config/env or from an earlier failed direct download on this PVE node).
func shouldDisablePVEISODownloadUpFront(cfg *Configuration) (bool, string) {
	if rawEnv := strings.TrimSpace(os.Getenv("LUDUS_PACKER_ISO_DOWNLOAD_PVE")); rawEnv != "" {
		if parsed, err := strconv.ParseBool(rawEnv); err == nil && !parsed {
			return true, "LUDUS_PACKER_ISO_DOWNLOAD_PVE=false"
		}
	}
	if cfg != nil && cfg.PackerISODownloadPVE != nil && !*cfg.PackerISODownloadPVE {
		return true, "packer_iso_download_pve=false in config"
	}
	if cfg != nil && isPVEDirectISODownloadUnavailable(cfg.ProxmoxURL, cfg.ProxmoxNode) {
		return true, fmt.Sprintf("Proxmox node %s previously failed direct internet ISO download", cfg.ProxmoxNode)
	}
	return false, ""
}

// isPVEISODownloadFailure reports whether Packer output shows a failure in
// packer-plugin-proxmox's `stepDownloadISOOnPVE` (`POST .../download-url`).
func isPVEISODownloadFailure(logOutput string) bool {
	lower := strings.ToLower(logOutput)
	if strings.Contains(lower, "failed to download iso with all the provided urls") {
		return true
	}
	if strings.Contains(lower, "failed to download iso from ") {
		return true
	}
	if strings.Contains(lower, "/download-url") &&
		(strings.Contains(lower, "failed") || strings.Contains(lower, "error")) {
		return true
	}
	return false
}

// isPVENetworkUnreachableFailure reports whether the PVE download failure came
// from Proxmox lacking outbound network/DNS reachability rather than an HTTP
// 404 on a single bad ISO URL.
func isPVENetworkUnreachableFailure(logOutput string) bool {
	lower := strings.ToLower(logOutput)
	markers := []string{
		"network is unreachable",
		"no route to host",
		"connection timed out",
		"temporary failure in name resolution",
		"could not resolve host",
		"name or service not known",
		"connection refused",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// stagePackerTemplateFile prepares a temporary staged `.pkr.hcl` or `.pkr.json`
// outside `/opt/ludus/{packer,users}` when build-time rewrites are needed so
// recursive `findFiles(..., "pkr.hcl", "pkr.json")` discovery never sees the
// staged file and the original template on disk is never modified.
func stagePackerTemplateFile(packerFile string, opts packerStageOptions) (string, func(), bool, error) {
	noopCleanup := func() {}

	src, err := os.ReadFile(packerFile)
	if err != nil {
		return "", noopCleanup, false, fmt.Errorf("reading packer template %s: %w", packerFile, err)
	}

	origDir := filepath.Dir(packerFile)
	var stageDir string
	cleanup := noopCleanup

	if hasArchivedDebianSecurityISO(src) {
		tmpDir, mErr := os.MkdirTemp("", "ludus-packer-stage-*")
		if mErr != nil {
			return "", noopCleanup, false, fmt.Errorf("creating staged packer dir: %w", mErr)
		}
		stagedHTTP, hErr := stageArchivedDebianHTTPDir(origDir, tmpDir)
		if hErr != nil {
			_ = os.RemoveAll(tmpDir)
			return "", noopCleanup, false, fmt.Errorf("staging archived Debian preseed dir: %w", hErr)
		}
		if stagedHTTP != "" {
			stageDir = tmpDir
			cleanup = func() { _ = os.RemoveAll(stageDir) }
			opts.StagedHTTPDir = stagedHTTP
		} else {
			_ = os.RemoveAll(tmpDir)
		}
	}

	res, err := preparePackerTemplateBytes(src, packerFile, opts)
	if err != nil {
		cleanup()
		return "", noopCleanup, false, err
	}
	if !res.Changed {
		cleanup()
		return packerFile, noopCleanup, res.HasPVEDownload, nil
	}

	if stageDir == "" {
		stageDir, err = os.MkdirTemp("", "ludus-packer-stage-*")
		if err != nil {
			return "", noopCleanup, res.HasPVEDownload, fmt.Errorf("creating staged packer dir: %w", err)
		}
		cleanup = func() {
			_ = os.RemoveAll(stageDir)
		}
	}

	stagedPath := filepath.Join(stageDir, filepath.Base(packerFile))
	if err := os.WriteFile(stagedPath, res.Content, 0600); err != nil {
		cleanup()
		return "", noopCleanup, res.HasPVEDownload, fmt.Errorf("writing staged packer template: %w", err)
	}

	// Symlink sibling files/directories (e.g. http/, ansible/, scripts/, iso/) so templates
	// referencing ${path.root}/... resolve identically to the original template directory.
	if entries, readErr := os.ReadDir(origDir); readErr == nil {
		baseName := filepath.Base(packerFile)
		for _, entry := range entries {
			if entry.Name() == baseName {
				continue
			}
			if opts.StagedHTTPDir != "" && entry.Name() == "http" {
				continue
			}
			_ = os.Symlink(filepath.Join(origDir, entry.Name()), filepath.Join(stageDir, entry.Name()))
		}
	}

	return stagedPath, cleanup, res.HasPVEDownload, nil
}

func preparePackerTemplateBytes(src []byte, filename string, opts packerStageOptions) (packerStageResult, error) {
	if strings.HasSuffix(strings.ToLower(filename), ".json") {
		return preparePackerJSONBytes(src, opts)
	}
	return preparePackerHCLBytes(src, filename, opts)
}

func hclAttrRawText(attr *hclwrite.Attribute) string {
	if attr == nil {
		return ""
	}
	return strings.TrimSpace(string(attr.Expr().BuildTokens(nil).Bytes()))
}

func hclAttrEnablesPVEDownload(attr *hclwrite.Attribute) bool {
	if attr == nil {
		return false
	}
	raw := strings.Trim(hclAttrRawText(attr), `"`)
	return !strings.EqualFold(raw, "false")
}

func preparePackerHCLBytes(src []byte, filename string, opts packerStageOptions) (packerStageResult, error) {
	var res packerStageResult

	file, diags := hclwrite.ParseConfig(src, filepath.Base(filename), hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return res, fmt.Errorf("parsing HCL template %s: %s", filename, diags.Error())
	}

	rootBody := file.Body()
	if rewriteHCLBodyDebianURLs(rootBody) {
		res.Changed = true
	}
	for _, block := range rootBody.Blocks() {
		if block.Type() != "source" {
			continue
		}
		labels := block.Labels()
		if len(labels) == 0 || (labels[0] != "proxmox-iso" && labels[0] != "proxmox") {
			continue
		}

		sourceBody := block.Body()
		if attr := sourceBody.GetAttribute("iso_download_pve"); hclAttrEnablesPVEDownload(attr) {
			res.HasPVEDownload = true
			if opts.DisablePVEDownload {
				sourceBody.SetAttributeValue("iso_download_pve", cty.False)
				res.Changed = true
			}
		}

		for _, nested := range sourceBody.Blocks() {
			switch nested.Type() {
			case "boot_iso", "additional_iso_files":
				nestedBody := nested.Body()
				if attr := nestedBody.GetAttribute("iso_download_pve"); hclAttrEnablesPVEDownload(attr) {
					res.HasPVEDownload = true
					if opts.DisablePVEDownload {
						nestedBody.SetAttributeValue("iso_download_pve", cty.False)
						res.Changed = true
					}
				}
			}
		}

		// packer-plugin-proxmox embeds Packer's HTTPConfig without QEMU's `http_ip`
		// field; strip any legacy `http_ip` attribute on `source "proxmox-iso"` so
		// Packer validation never fails with `An argument named "http_ip" is not expected here`.
		if sourceBody.GetAttribute("http_ip") != nil {
			sourceBody.RemoveAttribute("http_ip")
			res.Changed = true
		}

		if opts.StagedHTTPDir != "" && sourceBody.GetAttribute("http_directory") != nil {
			sourceBody.SetAttributeValue("http_directory", cty.StringVal(opts.StagedHTTPDir))
			res.Changed = true
		}

		if opts.EdgeProxy.Enabled {
			hasHTTP := sourceBody.GetAttribute("http_directory") != nil || sourceBody.GetAttribute("http_content") != nil
			if hasHTTP && sourceBody.GetAttribute("http_bind_address") == nil && opts.EdgeProxy.HTTPBindAddr != "" {
				// Packer's HTTPConfig forbids setting both http_interface and http_bind_address.
				sourceBody.RemoveAttribute("http_interface")
				sourceBody.SetAttributeValue("http_bind_address", cty.StringVal(opts.EdgeProxy.HTTPBindAddr))
				if opts.EdgeProxy.HTTPPort > 0 {
					portVal := cty.NumberIntVal(int64(opts.EdgeProxy.HTTPPort))
					sourceBody.SetAttributeValue("http_port_min", portVal)
					sourceBody.SetAttributeValue("http_port_max", portVal)
				}
				res.Changed = true
			}
			// When Packer binds its HTTP preseed server to 127.0.0.1 inside the ludus
			// container and reverse-forwards via ludus-edge (192.0.2.254), Packer's own
			// `{{ .HTTPIP }}` template variable would resolve to 127.0.0.1 (the guest VM's
			// loopback). Rewrite literal `{{ .HTTPIP }}` in boot_command to ludus-edge's NAT IP.
			if hasHTTP && opts.EdgeProxy.HTTPIP != "" {
				if bootAttr := sourceBody.GetAttribute("boot_command"); bootAttr != nil {
					tokens := bootAttr.Expr().BuildTokens(nil)
					bootChanged := false
					for _, tok := range tokens {
						if tok.Type == hclsyntax.TokenQuotedLit && packerBootCmdHTTPIPPattern.Match(tok.Bytes) {
							tok.Bytes = packerBootCmdHTTPIPPattern.ReplaceAll(tok.Bytes, []byte(opts.EdgeProxy.HTTPIP))
							bootChanged = true
						}
					}
					if bootChanged {
						sourceBody.SetAttributeRaw("boot_command", tokens)
						res.Changed = true
					}
				}
			}

			commRaw := strings.Trim(hclAttrRawText(sourceBody.GetAttribute("communicator")), `"`)
			isNonSSH := strings.EqualFold(commRaw, "winrm") || strings.EqualFold(commRaw, "none")
			if !isNonSSH && sourceBody.GetAttribute("ssh_proxy_host") == nil && opts.EdgeProxy.SSHProxyHost != "" {
				sourceBody.SetAttributeValue("ssh_proxy_host", cty.StringVal(opts.EdgeProxy.SSHProxyHost))
				if opts.EdgeProxy.SSHProxyPort > 0 {
					sourceBody.SetAttributeValue("ssh_proxy_port", cty.NumberIntVal(int64(opts.EdgeProxy.SSHProxyPort)))
				}
				res.Changed = true
			}
		}
	}

	if !res.Changed {
		res.Content = src
		return res, nil
	}

	out := file.Bytes()
	// Because the staged file lives outside the template directory while Packer
	// runs with cmd.Dir set to the original template directory, path.cwd resolves
	// to the original template directory whereas path.root would resolve to /tmp.
	if bytes.Contains(out, []byte("path.root")) {
		out = bytes.ReplaceAll(out, []byte("path.root"), []byte("path.cwd"))
	}
	res.Content = out
	return res, nil
}

func jsonValueEnablesPVEDownload(v any) bool {
	switch typed := v.(type) {
	case bool:
		return typed
	case string:
		trimmed := strings.TrimSpace(typed)
		return trimmed != "" && !strings.EqualFold(trimmed, "false")
	default:
		return false
	}
}

func preparePackerJSONBytes(src []byte, opts packerStageOptions) (packerStageResult, error) {
	var res packerStageResult

	var doc map[string]any
	if err := json.Unmarshal(src, &doc); err != nil {
		return res, fmt.Errorf("parsing JSON packer template: %w", err)
	}

	if _, urlChanged := rewriteJSONDebianURLs(doc); urlChanged {
		res.Changed = true
	}

	buildersRaw, ok := doc["builders"].([]any)
	if !ok {
		res.Content = src
		return res, nil
	}

	for _, item := range buildersRaw {
		builder, ok := item.(map[string]any)
		if !ok {
			continue
		}
		builderType, _ := builder["type"].(string)
		if builderType != "proxmox" && builderType != "proxmox-iso" {
			continue
		}

		if jsonValueEnablesPVEDownload(builder["iso_download_pve"]) {
			res.HasPVEDownload = true
			if opts.DisablePVEDownload {
				builder["iso_download_pve"] = false
				res.Changed = true
			}
		}

		if bootISO, ok := builder["boot_iso"].(map[string]any); ok {
			if jsonValueEnablesPVEDownload(bootISO["iso_download_pve"]) {
				res.HasPVEDownload = true
				if opts.DisablePVEDownload {
					bootISO["iso_download_pve"] = false
					res.Changed = true
				}
			}
		}

		if addISOs, ok := builder["additional_iso_files"].([]any); ok {
			for _, addItem := range addISOs {
				addMap, ok := addItem.(map[string]any)
				if !ok {
					continue
				}
				if jsonValueEnablesPVEDownload(addMap["iso_download_pve"]) {
					res.HasPVEDownload = true
					if opts.DisablePVEDownload {
						addMap["iso_download_pve"] = false
						res.Changed = true
					}
				}
			}
		}

		if _, hasLegacyHTTPIP := builder["http_ip"]; hasLegacyHTTPIP {
			delete(builder, "http_ip")
			res.Changed = true
		}

		if opts.StagedHTTPDir != "" {
			if _, hasHTTPDir := builder["http_directory"]; hasHTTPDir {
				builder["http_directory"] = opts.StagedHTTPDir
				res.Changed = true
			}
		}

		if opts.EdgeProxy.Enabled {
			_, hasHTTPDir := builder["http_directory"]
			_, hasHTTPContent := builder["http_content"]
			_, hasBindAddr := builder["http_bind_address"]
			if (hasHTTPDir || hasHTTPContent) && !hasBindAddr && opts.EdgeProxy.HTTPBindAddr != "" {
				delete(builder, "http_interface")
				builder["http_bind_address"] = opts.EdgeProxy.HTTPBindAddr
				if opts.EdgeProxy.HTTPPort > 0 {
					builder["http_port_min"] = int(opts.EdgeProxy.HTTPPort)
					builder["http_port_max"] = int(opts.EdgeProxy.HTTPPort)
				}
				res.Changed = true
			}
			if (hasHTTPDir || hasHTTPContent) && opts.EdgeProxy.HTTPIP != "" {
				if bootCmds, ok := builder["boot_command"].([]any); ok {
					for i, item := range bootCmds {
						if s, ok := item.(string); ok && packerBootCmdHTTPIPPattern.MatchString(s) {
							bootCmds[i] = packerBootCmdHTTPIPPattern.ReplaceAllString(s, opts.EdgeProxy.HTTPIP)
							res.Changed = true
						}
					}
				}
			}

			commStr, _ := builder["communicator"].(string)
			isNonSSH := strings.EqualFold(commStr, "winrm") || strings.EqualFold(commStr, "none")
			_, hasSSHProxy := builder["ssh_proxy_host"]
			if !isNonSSH && !hasSSHProxy && opts.EdgeProxy.SSHProxyHost != "" {
				builder["ssh_proxy_host"] = opts.EdgeProxy.SSHProxyHost
				if opts.EdgeProxy.SSHProxyPort > 0 {
					builder["ssh_proxy_port"] = opts.EdgeProxy.SSHProxyPort
				}
				res.Changed = true
			}
		}
	}

	if !res.Changed {
		res.Content = src
		return res, nil
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return res, fmt.Errorf("marshaling staged JSON packer template: %w", err)
	}
	res.Content = append(encoded, '\n')
	return res, nil
}
