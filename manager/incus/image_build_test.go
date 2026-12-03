//go:build linux

package incus

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"

	"runman-agent/db"
	"runman-agent/proto/agent"
)

func TestReadyImageBuildDoesNotBlockOtherImages(t *testing.T) {
	var m Manager
	entered := make(chan struct{})
	release := make(chan struct{})
	var released sync.Once
	unblock := func() { released.Do(func() { close(release) }) }
	defer unblock()
	done := make(chan error, 1)
	noAlias := func() (bool, error) { return false, nil }
	go func() {
		done <- m.prepareReadyImage("alpine", noAlias, func() error {
			close(entered)
			<-release
			return context.DeadlineExceeded
		})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first builder did not start")
	}
	if err := m.prepareReadyImage("alpine", noAlias, func() error {
		return errors.New("duplicate build started")
	}); err == nil || !strings.Contains(err.Error(), imageBuilderName("alpine")) {
		t.Fatalf("expected a busy response naming the existing builder, got %v", err)
	}
	built := false
	if err := m.prepareReadyImage("debian", func() (bool, error) {
		return built, nil
	}, func() error {
		built = true
		return nil
	}); err != nil || !built {
		t.Fatalf("other image was not built: %v", err)
	}
	unblock()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected builder timeout, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first builder did not return")
	}
	retryStarted := false
	err := m.prepareReadyImage("alpine", func() (bool, error) {
		return retryStarted, nil
	}, func() error {
		retryStarted = true
		return nil
	})
	if err != nil || !retryStarted {
		t.Fatalf("previous failure left the image locally locked: %v", err)
	}
}

func TestImageLookupFailureDoesNotStartBuilder(t *testing.T) {
	var m Manager
	err := m.prepareReadyImage("alpine", func() (bool, error) {
		return false, context.DeadlineExceeded
	}, func() error {
		t.Fatal("lookup failure must not be interpreted as a missing alias")
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout, got %v", err)
	}
}

type builderMarkerClient struct {
	incus.InstanceServer
	marker  string
	content string
}

func (c builderMarkerClient) GetInstanceFile(_, path string) (io.ReadCloser, *incus.InstanceFileResponse, error) {
	if path == c.marker {
		return io.NopCloser(strings.NewReader(c.content)), nil, nil
	}
	return nil, nil, api.StatusErrorf(http.StatusNotFound, "missing marker")
}

func TestBuilderReadinessRecognizesFailureAndCancellation(t *testing.T) {
	failure := builderMarkerClient{marker: "/root/build_failed"}
	if err := waitForBuilderPackages(context.Background(), failure, "builder-test"); err == nil || !strings.Contains(err.Error(), "failed package installation") {
		t.Fatalf("expected immediate build failure, got %v", err)
	}
	failure.content = "network\n"
	if err := waitForBuilderPackages(context.Background(), failure, "builder-test"); err == nil || !strings.Contains(err.Error(), "could not start Alpine networking") {
		t.Fatalf("expected a distinct networking failure, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitForBuilderPackages(ctx, builderMarkerClient{}, "builder-test"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

type stoppedBuilderTestClient struct {
	lifecycleTestClient
	instance *api.Instance
	deletes  int
}

type builderStopTestClient struct {
	stoppedBuilderTestClient
	stops        []bool
	synced       bool
	graceful     *api.Operation
	waitErr      error
	afterFailure func(*builderStopTestClient)
}

func (c *builderStopTestClient) UpdateInstanceState(_ string, request api.InstanceStatePut, _ string) (incus.Operation, error) {
	c.stops = append(c.stops, request.Force)
	if request.Force {
		c.state = &api.InstanceState{StatusCode: api.Stopped}
		return removalTestOperation{id: "forced"}, nil
	}
	return removalTestOperation{id: "graceful"}, nil
}

func (c *builderStopTestClient) ExecInstance(_ string, request api.InstanceExecPost, _ *incus.InstanceExecArgs) (incus.Operation, error) {
	if len(request.Command) != 1 || request.Command[0] != "sync" {
		return nil, errors.New("expected builder sync")
	}
	c.synced = true
	return removalTestOperation{id: "sync"}, nil
}

func (c *builderStopTestClient) GetOperationWait(id string, _ int) (*api.Operation, string, error) {
	if id == "graceful" {
		if c.afterFailure != nil {
			c.afterFailure(c)
		}
		return c.graceful, "", c.waitErr
	}
	return &api.Operation{StatusCode: api.Success}, "", nil
}

func TestStopPreparedImageBuilder(t *testing.T) {
	const alias = "alpine/amd64/ready-security-v1"
	name := imageBuilderName(alias)
	for _, test := range []struct {
		name         string
		waitErr      error
		afterFailure func(*builderStopTestClient)
		wantForce    bool
	}{
		{name: "confirmed graceful shutdown timeout", wantForce: true},
		{name: "unknown operation result", waitErr: context.DeadlineExceeded},
		{name: "builder PID changed", afterFailure: func(c *builderStopTestClient) {
			c.state = &api.InstanceState{StatusCode: api.Running, Pid: 9001}
		}},
		{name: "builder generation changed", afterFailure: func(c *builderStopTestClient) {
			c.instance.Config["volatile.uuid"] = "df349b0c-d182-4d6b-a731-8361338519f0"
		}},
		{name: "new stop in progress", afterFailure: func(c *builderStopTestClient) {
			c.operations = []api.Operation{{StatusCode: api.Running, Description: "Stopping instance"}}
		}},
		{name: "image publish in progress", afterFailure: func(c *builderStopTestClient) {
			c.operations = []api.Operation{{StatusCode: api.Running, Description: "Downloading image"}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &builderStopTestClient{
				stoppedBuilderTestClient: stoppedBuilderTestClient{
					lifecycleTestClient: lifecycleTestClient{state: &api.InstanceState{StatusCode: api.Running, Pid: 9000}},
					instance: &api.Instance{Type: string(api.InstanceTypeContainer), InstancePut: api.InstancePut{
						Config: map[string]string{"volatile.uuid": originalGeneration, imageBuilderAliasKey: alias},
					}},
				},
				graceful: &api.Operation{
					StatusCode: api.Failure,
					Err:        `Failed shutting down instance, status is "Running": context deadline exceeded`,
				},
				waitErr:      test.waitErr,
				afterFailure: test.afterFailure,
			}
			err := stopPreparedImageBuilder(context.Background(), client, name, alias, originalGeneration)
			if test.wantForce {
				if err != nil || len(client.stops) != 2 || client.stops[0] || !client.stops[1] || !client.synced {
					t.Fatalf("expected graceful stop, sync and one forced stop, got %v, sync=%t, err=%v", client.stops, client.synced, err)
				}
			} else if err == nil || len(client.stops) != 1 || client.stops[0] || client.synced {
				t.Fatalf("unexpected forced stop or sync: %v, sync=%t, err=%v", client.stops, client.synced, err)
			}
		})
	}
}

func (c *stoppedBuilderTestClient) GetInstance(string) (*api.Instance, string, error) {
	if c.instance == nil {
		return nil, "", api.StatusErrorf(http.StatusNotFound, "missing builder")
	}
	return c.instance, "", nil
}

func (c *stoppedBuilderTestClient) DeleteInstance(string) (incus.Operation, error) {
	c.deletes++
	c.instance = nil
	return removalTestOperation{id: "delete-builder"}, nil
}

func TestReclaimStoppedImageBuilder(t *testing.T) {
	const readyAlias = "alpine/amd64/ready-security-v1"
	name := imageBuilderName(readyAlias)
	for _, test := range []struct {
		name        string
		owner       string
		status      api.StatusCode
		operations  []api.Operation
		wantDeletes int
	}{
		{"owned and stopped", readyAlias, api.Stopped, nil, 1},
		{"stopped with stopped publish operation", readyAlias, api.Stopped, []api.Operation{
			{ID: "finished", StatusCode: api.Failure, Description: "Downloading image"},
		}, 1},
		{"unowned", "", api.Stopped, nil, 0},
		{"still running", readyAlias, api.Running, nil, 0},
		{"still stopping", readyAlias, api.Stopped, []api.Operation{
			{
				ID: "stop-in-flight", StatusCode: api.Running, Description: "Stopping instance",
				Resources: map[string][]string{"instances": {"/1.0/instances/" + name}},
			},
		}, 0},
		{"publish with no source resource", readyAlias, api.Stopped, []api.Operation{
			{ID: "publish-in-flight", StatusCode: api.Running, Description: "Downloading image"},
		}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &stoppedBuilderTestClient{
				lifecycleTestClient: lifecycleTestClient{
					operations: test.operations,
					state:      &api.InstanceState{StatusCode: api.Stopped},
					result:     &api.Operation{StatusCode: api.Success},
				},
				instance: &api.Instance{
					InstancePut: api.InstancePut{Config: map[string]string{
						"volatile.uuid":      originalGeneration,
						imageBuilderAliasKey: test.owner,
					}},
					Name:       name,
					Type:       string(api.InstanceTypeContainer),
					StatusCode: test.status,
				},
			}
			err := reclaimStoppedImageBuilder(client, name, readyAlias)
			if (err == nil) != (test.wantDeletes == 1) {
				t.Fatalf("unexpected result: %v", err)
			}
			if client.deletes != test.wantDeletes {
				t.Fatalf("submitted %d deletes, expected %d", client.deletes, test.wantDeletes)
			}
		})
	}
}

func TestConcurrentIncusCreatesReserveDifferentIPs(t *testing.T) {
	database, err := db.Init(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	m := Manager{db: database}
	var first, second *db.IncusVMConfig
	var firstErr, secondErr error
	var jobs sync.WaitGroup
	jobs.Add(2)
	go func() {
		defer jobs.Done()
		first, firstErr = m.reserveIncusNetwork("first", "alpine")
	}()
	go func() {
		defer jobs.Done()
		second, secondErr = m.reserveIncusNetwork("second", "alpine")
	}()
	jobs.Wait()
	if firstErr != nil || secondErr != nil {
		t.Fatalf("reserve IPs: %v, %v", firstErr, secondErr)
	}
	if first.Idx == second.Idx || first.IPv4 == second.IPv4 {
		t.Fatalf("same reservation: %+v, %+v", first, second)
	}
	retry, err := m.reserveIncusNetwork("first", "alpine")
	if err != nil || retry.Idx != first.Idx {
		t.Fatalf("retry did not retain original reservation: %+v, %v", retry, err)
	}
}

type provisioningTestClient struct {
	incus.InstanceServer
	ctx            context.Context
	builderStarted chan<- api.InstancesPost
	guestRequest   chan<- api.InstancesPost
}

func (c provisioningTestClient) Disconnect() {}

func (c provisioningTestClient) GetOperations() ([]api.Operation, error) {
	return nil, nil
}

func (c provisioningTestClient) GetInstance(string) (*api.Instance, string, error) {
	return nil, "", api.StatusErrorf(http.StatusNotFound, "no existing instance")
}

func (c provisioningTestClient) GetImageAlias(name string) (*api.ImageAliasesEntry, string, error) {
	if strings.HasPrefix(name, "debian/") {
		return &api.ImageAliasesEntry{Name: name}, "", nil
	}
	return nil, "", api.StatusErrorf(http.StatusNotFound, "no ready image")
}

func (c provisioningTestClient) CreateInstance(request api.InstancesPost) (incus.Operation, error) {
	if strings.HasPrefix(request.Name, "builder-") {
		c.builderStarted <- request
		<-c.ctx.Done()
		return nil, c.ctx.Err()
	}
	c.guestRequest <- request
	return removalTestOperation{id: "create"}, nil
}

func (c provisioningTestClient) UpdateInstanceState(string, api.InstanceStatePut, string) (incus.Operation, error) {
	return removalTestOperation{id: "start"}, nil
}

func (c provisioningTestClient) GetOperationWait(string, int) (*api.Operation, string, error) {
	return &api.Operation{StatusCode: api.Success, Metadata: map[string]any{"return": float64(0)}}, "", nil
}

func (c provisioningTestClient) ExecInstance(string, api.InstanceExecPost, *incus.InstanceExecArgs) (incus.Operation, error) {
	return removalTestOperation{id: "exec"}, nil
}

func (c provisioningTestClient) CreateInstanceFile(string, string, incus.InstanceFileArgs) error {
	return nil
}

func (c provisioningTestClient) DeleteInstanceFile(string, string) error {
	return nil
}

func TestCreateVMFromReadyImageWhileAnotherBuilderIsStalled(t *testing.T) {
	database, err := db.Init(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	builderStarted := make(chan api.InstancesPost, 1)
	guestRequest := make(chan api.InstancesPost, 1)
	m := Manager{
		db: database,
		connectProvisioning: func(ctx context.Context) (incus.InstanceServer, error) {
			return provisioningTestClient{ctx: ctx, builderStarted: builderStarted, guestRequest: guestRequest}, nil
		},
	}

	coldCtx, cancelCold := context.WithCancel(context.Background())
	defer cancelCold()
	coldResult := make(chan error, 1)
	go func() {
		coldResult <- m.CreateVM(coldCtx, &agent.CmdCreateVM{VmId: "cold-alpine", OsImage: "alpine"})
	}()
	var builder api.InstancesPost
	select {
	case builder = <-builderStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("cold builder did not enter Incus creation")
	}
	userData := builder.Config["cloud-init.user-data"]
	networkSetup := strings.Index(userData, "timeout -k 5 30 rc-service networking start")
	packageInstall := strings.Index(userData, "apk upgrade -U -a")
	if strings.Contains(userData, "\npackages:") || networkSetup < 0 || packageInstall < networkSetup {
		t.Fatalf("Alpine builder must start networking before its first package operation:\n%s", userData)
	}

	hotResult := make(chan error, 1)
	go func() {
		hotResult <- m.CreateVM(context.Background(), &agent.CmdCreateVM{VmId: "ready-debian", OsImage: "debian"})
	}()
	select {
	case err := <-hotResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a stalled builder blocked creation from a ready image")
	}
	var request api.InstancesPost
	select {
	case request = <-guestRequest:
	default:
		t.Fatal("successful CreateVM did not submit a guest request")
	}
	if request.Name != "ready-debian" || !strings.HasSuffix(request.Source.Alias, "/ready") {
		t.Fatalf("unexpected request for ready guest: name=%q image=%q", request.Name, request.Source.Alias)
	}
	if _, err := database.GetVMConfig(request.Name); err != nil {
		t.Fatalf("created guest was not registered: %v", err)
	}

	cancelCold()
	select {
	case err := <-coldResult:
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), builder.Name) {
			t.Fatalf("expected cancellation identifying the builder, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cold builder did not release on cancellation")
	}
}
