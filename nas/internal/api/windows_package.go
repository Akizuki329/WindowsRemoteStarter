package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sync/atomic"
	"time"
)

const releasesURL = "https://api.github.com/repos/Akizuki329/WindowsRemoteStarter/releases"
const maxPackage = 128 << 20

var packageName = regexp.MustCompile(`^WRS-windows-v([0-9]+(?:\.[0-9]+)+-[a-f0-9]{7})\.zip$`)

type releaseAsset struct {
	ID     int64
	Name   string
	Size   int64
	Digest string
}

type windowsBuild struct {
	version string
	assetID int64
	data    []byte
}

// Publish the version and bytes together. In-flight downloads retain the old build.
type windowsCache struct {
	current atomic.Pointer[windowsBuild]
}

func (c *windowsCache) version() string {
	if b := c.current.Load(); b != nil {
		return b.version
	}
	return ""
}

func (c *windowsCache) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b := c.current.Load()
	if b == nil || r.PathValue("package") != b.version+".zip" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	http.ServeContent(w, r, b.version+".zip", time.Time{}, bytes.NewReader(b.data))
}

func (s *Server) RefreshWindows(ctx context.Context) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if proxy := os.Getenv("WRS_UPDATE_PROXY"); proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			log.Print("Windows 更新代理地址无效")
			return
		}
		transport.Proxy = http.ProxyURL(u)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := s.windows.refresh(ctx, &http.Client{Transport: transport}, releasesURL); err != nil {
		log.Printf("Windows 发布包刷新失败: %v", err)
		return
	}
	log.Printf("Windows 发布包已缓存: %s", s.windows.version())
}

func releaseGet(ctx context.Context, client *http.Client, endpoint, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub Releases: %s", resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return data, err
}

func (c *windowsCache) refresh(ctx context.Context, client *http.Client, endpoint string) error {
	raw, err := releaseGet(ctx, client, endpoint+"?per_page=100", "application/vnd.github+json", 8<<20)
	if err != nil {
		return err
	}
	var releases []struct {
		Draft      bool
		Prerelease bool
		Published  time.Time `json:"published_at"`
		Assets     []releaseAsset
	}
	if err := json.Unmarshal(raw, &releases); err != nil {
		return err
	}
	var asset releaseAsset
	var published time.Time
	var build string
	for _, release := range releases {
		if release.Draft || release.Prerelease || !release.Published.After(published) {
			continue
		}
		for _, a := range release.Assets {
			if match := packageName.FindStringSubmatch(a.Name); match != nil {
				asset, published, build = a, release.Published, "V"+match[1]
				break
			}
		}
	}
	if asset.ID <= 0 || asset.Size <= 0 || asset.Size > maxPackage {
		return fmt.Errorf("没有可用的 Windows 正式发布包")
	}
	if prev := c.current.Load(); prev != nil && prev.assetID == asset.ID && prev.version == build {
		return nil
	}
	data, err := releaseGet(ctx, client, fmt.Sprintf("%s/assets/%d", endpoint, asset.ID), "application/octet-stream", asset.Size)
	if err != nil {
		return err
	}
	if int64(len(data)) != asset.Size || (asset.Digest != "" && asset.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(data))) {
		return fmt.Errorf("%s 长度或摘要不匹配", asset.Name)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	for _, name := range []string{"WRSHostManager.exe", "WRSHostService.exe", "WRSProvider.dll", "WRS-release.psd1", "Update-WRS.ps1", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "wrs-codesign.cer"} {
		f, err := z.Open("WRS-windows/" + name)
		if err != nil {
			return err
		}
		if name == "WRS-release.psd1" {
			manifest, err := io.ReadAll(io.LimitReader(f, 1<<20))
			if err != nil || !bytes.Contains(manifest, []byte("Version = '"+build+"'")) {
				f.Close()
				return fmt.Errorf("清单与包名版本不匹配: %s", asset.Name)
			}
		}
		f.Close()
	}
	c.current.Store(&windowsBuild{version: build, assetID: asset.ID, data: data})
	return nil
}
