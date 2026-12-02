//go:build linux

package incus

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"

	"runman-agent/db"
)

const (
	removalRequested = "requested"
	removalStopping  = "stopping"
	removalDeleting  = "deleting"
)

func (m *Manager) runRemoval(ctx context.Context, name string, background, reinstall bool) error {
	ctx, cancel := context.WithTimeout(ctx, lifecycleTimeout)
	defer cancel()

	task, err := m.db.GetIncusRemoval(name)
	if err != nil {
		return fmt.Errorf("read Incus deletion task for %s: %w", name, err)
	}
	if task == nil && background {
		return nil
	}
	if task != nil && task.ManualOnly != reinstall {
		return fmt.Errorf("Incus instance %s has a pending deletion or reinstall of a different type", name)
	}

	client, err := connectLifecycle(ctx)
	if err != nil {
		return fmt.Errorf("connect for Incus deletion of %s: %w", name, err)
	}
	defer client.Disconnect()

	if task == nil {
		instance, _, err := client.GetInstance(name)
		if api.StatusErrorCheck(err, http.StatusNotFound) {
			if err := checkLifecycleOperations(client, name); err != nil {
				return err
			}
			return m.completeRemoval(ctx, name, reinstall)
		}
		if err != nil {
			return fmt.Errorf("read the Incus instance to delete: %w", err)
		}
		generation, err := removalGeneration(instance)
		if err != nil {
			return err
		}
		task = &db.IncusRemoval{
			VMID: name, InstanceUUID: generation, Phase: removalRequested, ManualOnly: reinstall,
		}
		if err := m.db.SaveIncusRemoval(task); err != nil {
			return fmt.Errorf("record deletion request for %s: %w", name, err)
		}
	}
	if err := advanceRemoval(client, task, m.db.SaveIncusRemoval); err != nil {
		return fmt.Errorf("Incus deletion task for %s is recorded and deferred: %w", name, err)
	}

	if err := m.completeRemoval(ctx, name, reinstall); err != nil {
		return fmt.Errorf("finish deletion of %s: %w", name, err)
	}
	log.Printf("[Incus] Confirmed deletion of %s (instance %s)", name, task.InstanceUUID)
	return nil
}

func (m *Manager) completeRemoval(ctx context.Context, name string, reinstall bool) error {
	if !reinstall && m.OnDeleted != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		m.OnDeleted(cleanupCtx, name)
	}
	return m.db.CompleteIncusRemoval(name)
}

func removalGeneration(instance *api.Instance) (string, error) {
	id, err := uuid.Parse(instance.Config["volatile.uuid"])
	if err != nil || id == uuid.Nil {
		return "", fmt.Errorf("Incus instance %s has no valid volatile.uuid; deletion deferred", instance.Name)
	}
	return id.String(), nil
}

// advanceRemoval reports success only after a fresh Incus read confirms absence.
// A lost response leaves the phase recorded before submission so that a retry
// can observe the result without issuing the same mutation again.
func advanceRemoval(client incus.InstanceServer, task *db.IncusRemoval, save func(*db.IncusRemoval) error) error {
	name := task.VMID
	if err := checkLifecycleOperations(client, name); err != nil {
		return err
	}
	instance, _, err := client.GetInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read Incus instance %s: %w", name, err)
	}
	generation, err := removalGeneration(instance)
	if err != nil {
		return err
	}
	if generation != task.InstanceUUID {
		return fmt.Errorf("Incus instance %s was replaced (expected %s, found %s); deletion deferred",
			name, task.InstanceUUID, generation)
	}

	if task.Phase == removalDeleting {
		return fmt.Errorf("Incus delete of %s has an unconfirmed result (operation %q); instance still exists",
			name, task.OperationID)
	}
	status, err := verifiedLifecycleState(client, name)
	if err != nil {
		return fmt.Errorf("verify Incus instance %s before deletion: %w", name, err)
	}
	if (instance.StatusCode == api.Stopped) != (status == api.Stopped) {
		return fmt.Errorf("Incus instance %s changed during verification; deletion deferred", name)
	}
	if status != api.Stopped {
		if task.Phase == removalStopping {
			return fmt.Errorf("Incus stop of %s has an unconfirmed result (operation %q); instance is not stopped",
				name, task.OperationID)
		}
		if err := submitRemovalOperation(client, task, save, removalStopping); err != nil {
			return err
		}
		// Verify the generation and stopped state again before any delete.
		return advanceRemoval(client, task, save)
	}

	if err := submitRemovalOperation(client, task, save, removalDeleting); err != nil {
		return err
	}
	return advanceRemoval(client, task, save)
}

func submitRemovalOperation(client incus.InstanceServer, task *db.IncusRemoval,
	save func(*db.IncusRemoval) error, phase string) error {
	task.Phase, task.OperationID = phase, ""
	if err := save(task); err != nil {
		return fmt.Errorf("record Incus %s submission for %s: %w", phase, task.VMID, err)
	}
	var op incus.Operation
	var err error
	action := "stop"
	if phase == removalStopping {
		op, err = client.UpdateInstanceState(task.VMID, stopRequest(false), "")
	} else {
		action = "delete"
		op, err = client.DeleteInstance(task.VMID)
	}
	if err != nil {
		return fmt.Errorf("Incus %s submission for %s is unconfirmed: %w", action, task.VMID, err)
	}
	task.OperationID = op.Get().ID
	if err := save(task); err != nil {
		return fmt.Errorf("save Incus operation %s for %s: %w", task.OperationID, task.VMID, err)
	}
	result, _, err := client.GetOperationWait(task.OperationID, -1)
	if err != nil {
		return fmt.Errorf("wait for Incus %s of %s (operation %s): %w", action, task.VMID, task.OperationID, err)
	}
	if result.StatusCode != api.Success {
		// A known terminal failure is eligible for a bounded retry. An
		// incomplete wait response keeps the submission unresolved.
		if result.StatusCode.IsFinal() && task.Failures < 3 {
			task.Phase = removalRequested
			task.Failures++
			task.NextCheck = time.Now().Add(15 * time.Minute)
			if err := save(task); err != nil {
				return fmt.Errorf("schedule retry for Incus operation %s: %w", task.OperationID, err)
			}
		}
		return fmt.Errorf("Incus %s of %s (operation %s) returned %s: %s",
			action, task.VMID, task.OperationID, result.Status, result.Err)
	}
	return nil
}

// ReconcileDeletions handles at most one due task per tick.
func (m *Manager) ReconcileDeletions(ctx context.Context) {
	task, err := m.db.NextIncusRemoval(time.Now())
	if err != nil {
		log.Printf("[Incus] List pending deletions: %v", err)
	}
	if err != nil || task == nil {
		return
	}
	unlock := m.lockInstance(task.VMID, false)
	if unlock == nil {
		return
	}
	defer unlock()
	task, err = m.db.GetIncusRemoval(task.VMID)
	if err != nil || task == nil {
		return
	}
	if time.Now().Before(task.NextCheck) {
		return
	}
	backoff := [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}
	delay := backoff[min(task.Checks, len(backoff)-1)]
	task.Checks++
	task.NextCheck = time.Now().Add(delay)
	if err := m.db.SaveIncusRemoval(task); err != nil {
		log.Printf("[Incus] Defer reconciliation for %s: %v", task.VMID, err)
		return
	}
	if err := m.runRemoval(ctx, task.VMID, true, false); err != nil {
		log.Printf("[Incus] Deletion of %s deferred: %v", task.VMID, err)
	}
}
