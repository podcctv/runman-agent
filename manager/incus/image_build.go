//go:build linux

package incus

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"
)

const imageBuildTimeout = 12 * time.Minute

func imageBuilderName(alias string) string {
	digest := sha256.Sum256([]byte(alias))
	return fmt.Sprintf("builder-%x", digest[:12])
}

func (m *Manager) readyInstanceSource(ctx context.Context, distro string) (api.InstanceSource, error) {
	alias := distro
	switch distro {
	case "debian":
		alias = "debian/13/cloud"
	case "alpine":
		alias = m.alpineBase
		if alias == "" {
			alias = DefaultAlpineImage
		}
	}
	if !strings.Contains(alias, runtime.GOARCH) {
		alias += "/" + runtime.GOARCH
	}
	readyAlias := alias + "/ready"
	if distro == "alpine" {
		readyAlias = alias + "/" + alpineReadyImageRevision
	}

	err := m.prepareReadyImage(readyAlias, func() (bool, error) {
		return m.lookupReadyImage(ctx, readyAlias)
	}, func() error {
		return m.ensureReadyImage(ctx, alias, readyAlias, distro, distro == "alpine" && m.alpineBase != "")
	})
	if err != nil {
		return api.InstanceSource{}, err
	}
	return api.InstanceSource{Type: "image", Alias: readyAlias}, nil
}

func (m *Manager) lookupReadyImage(ctx context.Context, alias string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := m.connectProvisioning(ctx)
	if err != nil {
		return false, fmt.Errorf("connect to look up Incus image %s: %w", alias, err)
	}
	defer client.Disconnect()
	_, _, err = client.GetImageAlias(alias)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up Incus image %s: %w", alias, err)
	}
	return true, nil
}

func (m *Manager) prepareReadyImage(alias string, lookup func() (bool, error), build func() error) error {
	if ready, err := lookup(); ready || err != nil {
		return err
	}
	if _, occupied := m.imageBuilds.LoadOrStore(alias, struct{}{}); occupied {
		return fmt.Errorf("Incus ready image %s is being built by %s; retry once it is available", alias, imageBuilderName(alias))
	}
	defer m.imageBuilds.Delete(alias)

	if ready, err := lookup(); ready || err != nil {
		return err
	}
	if err := build(); err != nil {
		return fmt.Errorf("build Incus ready image %s with %s: %w", alias, imageBuilderName(alias), err)
	}
	if ready, err := lookup(); !ready && err == nil {
		return fmt.Errorf("Incus finished publishing but ready image %s was not found", alias)
	} else {
		return err
	}
}

func waitForBuilderPackages(ctx context.Context, client incus.InstanceServer, name string) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for _, marker := range []string{"/root/build_done", "/root/build_failed"} {
			file, _, err := client.GetInstanceFile(name, marker)
			if err == nil {
				_ = file.Close()
				if marker == "/root/build_done" {
					return nil
				}
				return fmt.Errorf("builder %s failed package installation or OpenSSH validation", name)
			}
			if !api.StatusErrorCheck(err, http.StatusNotFound) {
				return fmt.Errorf("check %s in builder %s: %w", marker, name, err)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for packages in builder %s: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}
