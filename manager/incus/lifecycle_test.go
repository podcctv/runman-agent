//go:build linux

package incus

import (
	"context"
	"errors"
	"strings"
	"testing"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"
)

type lifecycleTestClient struct {
	incus.InstanceServer
	operations []api.Operation
	listErr    error
	result     *api.Operation
	waitErr    error
	state      *api.InstanceState
	stateErr   error
}

func (c lifecycleTestClient) GetInstanceState(string) (*api.InstanceState, string, error) {
	return c.state, "", c.stateErr
}

func TestVerifiedLifecycleState(t *testing.T) {
	for _, test := range []struct {
		name   string
		status api.StatusCode
		pid    int64
		valid  bool
	}{
		{"running container", api.Running, 1234, true},
		{"frozen container", api.Frozen, 1234, true},
		{"stopped container", api.Stopped, 0, true},
		{"stopped with a live PID", api.Stopped, 1234, false},
		{"running without a PID", api.Running, -1, false},
		{"PID is host init", api.Running, 1, false},
		{"error state", api.Error, 0, false},
		{"stop in progress", api.Stopping, 1234, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := lifecycleTestClient{state: &api.InstanceState{StatusCode: test.status, Pid: test.pid}}
			status, err := verifiedLifecycleState(client, "test")
			if test.valid && (err != nil || status != test.status) {
				t.Fatalf("expected status %v, got %v, %v", test.status, status, err)
			}
			if !test.valid && err == nil {
				t.Fatalf("unexpectedly accepted status %v, PID %d", test.status, test.pid)
			}
		})
	}

	errInvalidPID := errors.New("Invalid PID -1")
	_, err := verifiedLifecycleState(lifecycleTestClient{stateErr: errInvalidPID}, "test")
	if !errors.Is(err, errInvalidPID) {
		t.Fatalf("expected invalid PID error, got %v", err)
	}
}

func (c lifecycleTestClient) GetOperations() ([]api.Operation, error) {
	return c.operations, c.listErr
}

func (c lifecycleTestClient) GetOperationWait(string, int) (*api.Operation, string, error) {
	return c.result, "", c.waitErr
}

func TestCheckLifecycleOperations(t *testing.T) {
	for _, test := range []struct {
		name, description, resource string
		status                      api.StatusCode
		blocked                     bool
	}{
		{"running stop on target", "Stopping instance", "/1.0/instances/test?project=default", api.Running, true},
		{"pending restart on target", "Restarting instance", "/1.0/instances/test", api.Pending, true},
		{"finished stop", "Stopping instance", "/1.0/instances/test", api.Failure, false},
		{"similar instance name", "Stopping instance", "/1.0/instances/test-other", api.Running, false},
		{"missing stop target", "Stopping instance", "", api.Running, true},
		{"exec on target", "Executing command", "/1.0/instances/test", api.Running, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			op := api.Operation{ID: "existing-id", Description: test.description, StatusCode: test.status}
			if test.resource != "" {
				op.Resources = map[string][]string{"instances": {test.resource}}
			}
			err := checkLifecycleOperations(lifecycleTestClient{operations: []api.Operation{op}}, "test")
			if test.blocked {
				if err == nil || !strings.Contains(err.Error(), op.ID) {
					t.Fatalf("expected a conflict with operation %s, got %v", op.ID, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}

	err := checkLifecycleOperations(lifecycleTestClient{listErr: context.DeadlineExceeded}, "test")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected operation list timeout, got %v", err)
	}
}

func TestWaitLifecycleOperation(t *testing.T) {
	for _, test := range []struct {
		name   string
		status api.StatusCode
		err    error
	}{
		{"finished successfully", api.Success, nil},
		{"still running", api.Running, nil},
		{"failed", api.Failure, nil},
		{"request timed out", 0, context.DeadlineExceeded},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := lifecycleTestClient{
				result:  &api.Operation{StatusCode: test.status, Status: test.status.String()},
				waitErr: test.err,
			}
			err := waitLifecycleOperation(client, "submitted-id", "test", "stop")
			if test.status == api.Success {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "submitted-id") {
				t.Fatalf("expected error with operation ID, got %v", err)
			}
			if test.err != nil && !errors.Is(err, test.err) {
				t.Fatalf("expected wrapped %v, got %v", test.err, err)
			}
		})
	}
}
