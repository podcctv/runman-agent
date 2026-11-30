//go:build linux

package incus

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"

	"runman-agent/db"
)

const originalGeneration = "8e0ccfa3-f7b4-4477-9191-93fb8444dfcd"

type removalTestClient struct {
	lifecycleTestClient
	instance      *api.Instance
	submissionErr error
	actions       []string
	stop          api.InstanceStatePut
}

func (c *removalTestClient) GetInstance(string) (*api.Instance, string, error) {
	if c.instance == nil {
		return nil, "", api.StatusErrorf(http.StatusNotFound, "missing instance")
	}
	return c.instance, "", nil
}

func (c *removalTestClient) UpdateInstanceState(_ string, req api.InstanceStatePut, _ string) (incus.Operation, error) {
	c.stop = req
	c.actions = append(c.actions, "stop")
	if c.submissionErr != nil {
		return nil, c.submissionErr
	}
	return removalTestOperation{id: "stop-id"}, nil
}

func (c *removalTestClient) DeleteInstance(string) (incus.Operation, error) {
	c.actions = append(c.actions, "delete")
	return removalTestOperation{id: "delete-id"}, nil
}

func (c *removalTestClient) GetOperationWait(id string, _ int) (*api.Operation, string, error) {
	if c.waitErr != nil {
		return nil, "", c.waitErr
	}
	switch id {
	case "stop-id":
		c.instance.StatusCode = api.Stopped
		c.state = &api.InstanceState{StatusCode: api.Stopped}
	case "delete-id":
		c.instance = nil
	}
	return &api.Operation{StatusCode: api.Success}, "", nil
}

type removalTestOperation struct {
	incus.Operation
	id string
}

func (op removalTestOperation) Get() api.Operation {
	return api.Operation{ID: op.id}
}

func TestIncusRemovalResumesWithoutRepeatingUnknownStop(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "agent.db")
	database, err := db.Init(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	task := &db.IncusRemoval{VMID: "vm", InstanceUUID: originalGeneration, Phase: removalRequested}
	client := &removalTestClient{
		lifecycleTestClient: lifecycleTestClient{state: &api.InstanceState{StatusCode: api.Running, Pid: 100}},
		instance: &api.Instance{
			InstancePut: api.InstancePut{Config: map[string]string{"volatile.uuid": originalGeneration}},
			Name:        "vm",
			StatusCode:  api.Running,
		},
		submissionErr: context.DeadlineExceeded,
	}
	if err := advanceRemoval(client, task, database.SaveIncusRemoval); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected lost stop response, got %v", err)
	}
	if client.stop.Force || client.stop.Timeout != gracefulStopSeconds {
		t.Fatalf("expected one bounded graceful stop, got %+v", client.stop)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := db.Init(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	task, err = reopened.NextIncusRemoval(time.Now())
	if err != nil || task == nil || task.Phase != removalStopping || task.OperationID != "" {
		t.Fatalf("expected unresolved stop intent, got %+v, %v", task, err)
	}
	client.submissionErr = nil
	if err := advanceRemoval(client, task, reopened.SaveIncusRemoval); err == nil {
		t.Fatal("unknown stop outcome with still-running guest must be deferred")
	}
	client.instance.StatusCode = api.Stopped
	client.state = &api.InstanceState{StatusCode: api.Stopped}
	if err := advanceRemoval(client, task, reopened.SaveIncusRemoval); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(client.actions, ","); got != "stop,delete" {
		t.Fatalf("unexpected submissions: %s", got)
	}
}

func TestIncusRemovalRetainsReplacementAndBrokenRuntime(t *testing.T) {
	for _, test := range []struct {
		name       string
		generation string
		pid        int64
	}{
		{"same-name replacement", "e9837138-b1cd-4e5e-b7d3-cdf770213df5", 100},
		{"invalid LXC PID", originalGeneration, -1},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &removalTestClient{
				lifecycleTestClient: lifecycleTestClient{state: &api.InstanceState{StatusCode: api.Running, Pid: test.pid}},
				instance: &api.Instance{
					InstancePut: api.InstancePut{Config: map[string]string{"volatile.uuid": test.generation}},
					Name:        "vm",
					StatusCode:  api.Running,
				},
			}
			task := &db.IncusRemoval{VMID: "vm", InstanceUUID: originalGeneration, Phase: removalRequested}
			if err := advanceRemoval(client, task, func(*db.IncusRemoval) error { return nil }); err == nil {
				t.Fatal("expected deletion to be deferred")
			}
			if len(client.actions) != 0 {
				t.Fatalf("unexpected submissions: %v", client.actions)
			}
		})
	}
}
