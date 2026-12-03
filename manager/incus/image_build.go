//go:build linux

package incus

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"runtime"
	"strings"
	"time"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"
)

const (
	imageBuildTimeout    = 12 * time.Minute
	imageBuilderAliasKey = "user.runman.ready-image-builder"
)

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

func reclaimStoppedImageBuilder(client incus.InstanceServer, name, alias string) error {
	instance, _, err := client.GetInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read builder %s: %w", name, err)
	}
	if instance.Type != string(api.InstanceTypeContainer) || instance.Config[imageBuilderAliasKey] != alias {
		return fmt.Errorf("existing instance %s is not an owned builder for %s", name, alias)
	}
	if instance.StatusCode != api.Stopped {
		return fmt.Errorf("previous image builder %s is %s; wait for it to stop or inspect it on the host", name, instance.StatusCode)
	}
	generation, err := removalGeneration(instance)
	if err != nil {
		return err
	}
	status, err := verifiedLifecycleState(client, name)
	if err != nil {
		return err
	}
	if status != api.Stopped {
		return fmt.Errorf("previous image builder %s no longer reports a stopped runtime", name)
	}
	if err := checkImageBuilderOperations(client, name); err != nil {
		return err
	}
	current, _, err := client.GetInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("recheck builder %s before deletion: %w", name, err)
	}
	currentGeneration, err := removalGeneration(current)
	if err != nil {
		return err
	}
	if currentGeneration != generation || current.StatusCode != api.Stopped || current.Config[imageBuilderAliasKey] != alias {
		return fmt.Errorf("previous image builder %s changed during verification", name)
	}
	op, err := client.DeleteInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("submit deletion of previous image builder %s: %w", name, err)
	}
	if err := waitLifecycleOperation(client, op.Get().ID, name, "delete previous builder"); err != nil {
		return err
	}
	return requireAbsentInstance(client, name)
}

func isImagePublication(description string) bool {
	switch description {
	case "Downloading image", "Creating image", "Publishing image":
		return true
	default:
		return false
	}
}

func checkImageBuilderOperations(client incus.InstanceServer, name string) error {
	operations, err := client.GetOperations()
	if err != nil {
		return fmt.Errorf("check operations for image builder %s: %w", name, err)
	}
	if err := checkActiveLifecycleOperations(operations, name); err != nil {
		return err
	}
	for _, op := range operations {
		// Incus can report a publish as "Downloading image" without
		// identifying its source instance in the operation resources.
		if !op.StatusCode.IsFinal() && isImagePublication(op.Description) {
			return fmt.Errorf("cannot change builder %s while Incus image operation %s is active", name, op.ID)
		}
	}
	return nil
}

func stopPreparedImageBuilder(ctx context.Context, client incus.InstanceServer, name, alias, generation string) error {
	state, err := ownedImageBuilderState(client, name, alias, generation)
	if err != nil || state.StatusCode == api.Stopped {
		return err
	}
	if err := checkLifecycleOperations(client, name); err != nil {
		return err
	}
	if err := submitInstanceState(client, name, stopRequest(false)); err != nil {
		var result *lifecycleOperationResultError
		if !errors.As(err, &result) || result.result.StatusCode != api.Failure ||
			!strings.HasPrefix(result.result.Err, "Failed shutting down instance") ||
			!strings.HasSuffix(result.result.Err, context.DeadlineExceeded.Error()) {
			return err
		}
		if err := checkImageBuilderOperations(client, name); err != nil {
			return err
		}
		current, err := ownedImageBuilderState(client, name, alias, generation)
		if err != nil || current.StatusCode == api.Stopped {
			return err
		}
		if current.Pid != state.Pid {
			return fmt.Errorf("image builder %s restarted during graceful stop (operation %s)", name, result.id)
		}
		if err := execInstanceForCreate(ctx, client, name, []string{"sync"}); err != nil {
			return fmt.Errorf("sync image builder %s before forced stop: %w", name, err)
		}
		if err := checkImageBuilderOperations(client, name); err != nil {
			return err
		}
		current, err = ownedImageBuilderState(client, name, alias, generation)
		if err != nil || current.StatusCode == api.Stopped {
			return err
		}
		if current.Pid != state.Pid {
			return fmt.Errorf("image builder %s restarted before forced stop (operation %s)", name, result.id)
		}
		log.Printf("[Incus] Graceful stop timed out for image builder %s (operation %s); forcing stop once", name, result.id)
		if err := submitInstanceState(client, name, stopRequest(true)); err != nil {
			return err
		}
	}
	state, err = ownedImageBuilderState(client, name, alias, generation)
	if err == nil && state.StatusCode != api.Stopped {
		return fmt.Errorf("Incus did not report image builder %s stopped after the operation", name)
	}
	return err
}

func ownedImageBuilderState(client incus.InstanceServer, name, alias, generation string) (*api.InstanceState, error) {
	instance, _, err := client.GetInstance(name)
	if err != nil {
		return nil, fmt.Errorf("read image builder %s: %w", name, err)
	}
	current, err := removalGeneration(instance)
	if err != nil {
		return nil, err
	}
	if current != generation || instance.Type != string(api.InstanceTypeContainer) || instance.Config[imageBuilderAliasKey] != alias {
		return nil, fmt.Errorf("image builder %s no longer matches the expected owner and generation", name)
	}
	state, _, err := client.GetInstanceState(name)
	if err != nil {
		return nil, fmt.Errorf("read runtime state for image builder %s: %w", name, err)
	}
	if (state.StatusCode == api.Stopped && state.Pid <= 0) || (state.StatusCode == api.Running && state.Pid > 1) {
		return state, nil
	}
	return nil, fmt.Errorf("runtime state of image builder %s is unverified (%s, PID %d)", name, state.StatusCode, state.Pid)
}

func waitForBuilderPackages(ctx context.Context, client incus.InstanceServer, name string) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for _, marker := range []string{"/root/build_done", "/root/build_failed"} {
			file, _, err := client.GetInstanceFile(name, marker)
			if err == nil {
				if marker == "/root/build_done" {
					_ = file.Close()
					return nil
				}
				reason, _ := io.ReadAll(io.LimitReader(file, 32))
				_ = file.Close()
				if strings.TrimSpace(string(reason)) == "network" {
					return fmt.Errorf("builder %s could not start Alpine networking before package installation", name)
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
