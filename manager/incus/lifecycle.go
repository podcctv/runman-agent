//go:build linux

package incus

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"
)

const (
	gracefulStopSeconds = 30
	lifecycleTimeout    = 60 * time.Second
)

func stopRequest(force bool) api.InstanceStatePut {
	request := api.InstanceStatePut{Action: "stop", Force: force}
	if !force {
		request.Timeout = gracefulStopSeconds
	}
	return request
}

func connectLifecycle(ctx context.Context) (incus.InstanceServer, error) {
	// A separate client keeps the deadline off the shared client. HTTP waits
	// on this connection inherit the same deadline as the request submission.
	return incus.ConnectIncusUnixWithContext(ctx, SocketPath, &incus.ConnectionArgs{SkipGetEvents: true})
}

func changeInstanceState(ctx context.Context, name string, request api.InstanceStatePut) error {
	ctx, cancel := context.WithTimeout(ctx, lifecycleTimeout)
	defer cancel()

	client, err := connectLifecycle(ctx)
	if err != nil {
		return fmt.Errorf("connect for Incus %s of %s: %w", request.Action, name, err)
	}
	defer client.Disconnect()

	if err := checkLifecycleOperations(client, name); err != nil {
		return err
	}
	if request.Action == "stop" || request.Action == "restart" {
		status, err := verifiedLifecycleState(client, name)
		if err != nil {
			return fmt.Errorf("verify Incus instance %s before %s: %w", name, request.Action, err)
		}
		if request.Action == "stop" && status == api.Stopped {
			return nil
		}
	}
	return submitInstanceState(client, name, request)
}

func removeInstance(ctx context.Context, name, expectedGeneration string) error {
	ctx, cancel := context.WithTimeout(ctx, lifecycleTimeout)
	defer cancel()

	client, err := connectLifecycle(ctx)
	if err != nil {
		return fmt.Errorf("connect for Incus deletion of %s: %w", name, err)
	}
	defer client.Disconnect()

	if err := checkLifecycleOperations(client, name); err != nil {
		return err
	}
	instance, _, err := client.GetInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read Incus instance %s before delete: %w", name, err)
	}
	generation, err := removalGeneration(instance)
	if err != nil {
		return err
	}
	if generation != expectedGeneration {
		return fmt.Errorf("Incus instance %s no longer belongs to generation %s", name, expectedGeneration)
	}
	status, err := verifiedLifecycleState(client, name)
	if err != nil {
		return fmt.Errorf("verify Incus instance %s before delete: %w", name, err)
	}
	if (instance.StatusCode == api.Stopped) != (status == api.Stopped) {
		return fmt.Errorf("Incus instance %s changed between inventory and detailed state (%s vs %s); deletion deferred",
			name, instance.StatusCode, status)
	}
	if status != api.Stopped {
		if err := submitInstanceState(client, name, stopRequest(false)); err != nil {
			return err
		}
		// Check again because an external caller could have started an
		// operation while we were waiting for the stop to complete.
		if err := checkLifecycleOperations(client, name); err != nil {
			return err
		}
		instance, _, err = client.GetInstance(name)
		if api.StatusErrorCheck(err, http.StatusNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read Incus instance %s after stop: %w", name, err)
		}
		current, err := removalGeneration(instance)
		if err != nil {
			return err
		}
		if current != generation || instance.StatusCode != api.Stopped {
			return fmt.Errorf("Incus instance %s changed during stop; deletion deferred", name)
		}
	}

	op, err := client.DeleteInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("submit Incus delete for %s: %w", name, err)
	}
	return waitLifecycleOperation(client, op.Get().ID, name, "delete")
}

func verifiedLifecycleState(client incus.InstanceServer, name string) (api.StatusCode, error) {
	// Basic instance inventory can report RUNNING while LXC cannot resolve
	// the init PID. Only the detailed state can establish a stop target.
	state, _, err := client.GetInstanceState(name)
	if err != nil {
		return 0, fmt.Errorf("read detailed state: %w", err)
	}
	switch state.StatusCode {
	case api.Stopped:
		if state.Pid <= 0 {
			return api.Stopped, nil
		}
	case api.Running, api.Ready, api.Frozen:
		if state.Pid > 1 {
			return state.StatusCode, nil
		}
	}
	return 0, fmt.Errorf("runtime state is unverified (%s, PID %d); inspect Incus before retrying",
		state.StatusCode, state.Pid)
}

func submitInstanceState(client incus.InstanceServer, name string, request api.InstanceStatePut) error {
	op, err := client.UpdateInstanceState(name, request, "")
	if err != nil {
		return fmt.Errorf("submit Incus %s for %s: %w", request.Action, name, err)
	}
	return waitLifecycleOperation(client, op.Get().ID, name, request.Action)
}

type lifecycleOperationResultError struct {
	action, name, id string
	result           *api.Operation
}

func (e *lifecycleOperationResultError) Error() string {
	return fmt.Sprintf("Incus %s of %s (operation %s) returned %s (%d): %s",
		e.action, e.name, e.id, e.result.Status, e.result.StatusCode, e.result.Err)
}

func waitLifecycleOperation(client incus.InstanceServer, id, name, action string) error {
	// The HTTP request context bounds the wait without cancelling the Incus
	// operation. A caller can use the operation ID to inspect it later.
	result, _, err := client.GetOperationWait(id, -1)
	if err != nil {
		return fmt.Errorf("wait for Incus %s of %s (operation %s): %w", action, name, id, err)
	}
	if result.StatusCode != api.Success {
		return &lifecycleOperationResultError{action: action, name: name, id: id, result: result}
	}
	return nil
}

func checkLifecycleOperations(client incus.InstanceServer, name string) error {
	operations, err := client.GetOperations()
	if err != nil {
		return fmt.Errorf("check Incus operations before changing %s: %w", name, err)
	}
	return checkActiveLifecycleOperations(operations, name)
}

func checkActiveLifecycleOperations(operations []api.Operation, name string) error {
	for _, op := range operations {
		if op.StatusCode.IsFinal() {
			continue
		}
		switch op.Description {
		case "Creating instance", "Starting instance", "Stopping instance", "Restarting instance",
			"Deleting instance", "Rebuilding instance", "Renaming instance", "Migrating instance",
			"Live-migrating instance", "Freezing instance", "Unfreezing instance", "Updating instance",
			"Restoring snapshot":
		default:
			continue
		}

		knownTarget := false
		for _, kind := range []string{"instances", "containers", "virtual-machines"} {
			for _, resource := range op.Resources[kind] {
				target, err := url.Parse(resource)
				if err != nil {
					continue
				}
				parts := strings.Split(strings.TrimPrefix(target.EscapedPath(), "/"), "/")
				if len(parts) != 3 || parts[0] != "1.0" || parts[1] != kind {
					continue
				}
				instanceName, err := url.PathUnescape(parts[2])
				if err != nil || instanceName == "" {
					continue
				}
				if instanceName == name {
					return fmt.Errorf("Incus instance %s already has %q in progress (operation %s)", name, op.Description, op.ID)
				}
				knownTarget = true
			}
		}
		if !knownTarget {
			return fmt.Errorf("cannot change Incus instance %s while %q has an unknown target (operation %s)", name, op.Description, op.ID)
		}
	}
	return nil
}
