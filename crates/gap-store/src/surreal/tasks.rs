//! Durable [`TaskStore`] implementation backed by the SurrealDB 3.x state model (`ADR-020`,
//! `RUN-080`..`RUN-086`, `INV-09`).

use gap_core::clock::Timestamp;
use gap_core::ids::{TaskId, TenantScope};

use crate::error::StoreError;
use crate::state_model::{
    checkpoint_progress_on_state, claim_lease_on_state, events_from_on_state,
    expire_stale_approvals_on_state, get_task_on_state, list_recoverable_tasks_on_state,
    list_tasks_on_state, prune_terminal_tasks_on_state, put_task_on_state, renew_lease_on_state,
    transition_task_on_state,
};
use crate::surreal::context::SurrealContextStore;
use crate::surreal::transport::SharedEngine;
use crate::tasks::{
    TaskEventRecord, TaskQueryFilter, TaskRecord, TaskStore, TaskTransitionRequest,
};

/// Standalone SurrealDB-backed [`TaskStore`] handle sharing the transactional engine with
/// [`SurrealContextStore`] (`ADR-020`).
#[derive(Debug, Clone)]
pub struct SurrealTaskStore {
    engine: SharedEngine,
}

impl SurrealTaskStore {
    /// Creates an isolated in-memory [`SurrealTaskStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            engine: std::sync::Arc::new(crate::surreal::transport::InMemorySurrealEngine::new()),
        }
    }

    /// Creates a [`SurrealTaskStore`] attached to an existing [`SurrealContextStore`].
    #[must_use]
    pub fn from_context_store(context: &SurrealContextStore) -> Self {
        Self {
            engine: context.shared_engine(),
        }
    }
}

impl Default for SurrealTaskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskStore for SurrealTaskStore {
    fn put_task(
        &self,
        tenant: &TenantScope,
        record: &TaskRecord,
        event: &TaskEventRecord,
    ) -> Result<(), StoreError> {
        let mut guard = self.engine.write()?;
        put_task_on_state(&mut guard.core, tenant.tenant().as_str(), record, event)
    }

    fn get_task(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> Result<Option<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(get_task_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            task_id,
        ))
    }

    fn events_from(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        from_seq: u64,
    ) -> Result<Vec<TaskEventRecord>, StoreError> {
        let guard = self.engine.read()?;
        events_from_on_state(&guard.core, tenant.tenant().as_str(), task_id, from_seq)
    }

    fn renew_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let mut guard = self.engine.write()?;
        renew_lease_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            expires_at,
        )
    }

    fn transition_task(
        &self,
        tenant: &TenantScope,
        req: &TaskTransitionRequest,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let mut guard = self.engine.write()?;
        transition_task_on_state(&mut guard.core, tenant.tenant().as_str(), req)
    }

    fn list_tasks(
        &self,
        tenant: &TenantScope,
        filter: &TaskQueryFilter,
    ) -> Result<Vec<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(list_tasks_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            filter,
        ))
    }

    fn claim_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let mut guard = self.engine.write()?;
        Ok(claim_lease_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            now,
            expires_at,
        )?
        .claimed)
    }

    fn list_recoverable_tasks(&self, tenant: &TenantScope) -> Result<Vec<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(list_recoverable_tasks_on_state(
            &guard.core,
            tenant.tenant().as_str(),
        ))
    }

    fn expire_stale_approvals(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        approval_ttl_ms: i64,
    ) -> Result<Vec<(TaskRecord, TaskEventRecord)>, StoreError> {
        let mut guard = self.engine.write()?;
        expire_stale_approvals_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            now,
            approval_ttl_ms,
        )
    }

    fn prune_terminal_tasks(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        retention_ms: i64,
    ) -> Result<usize, StoreError> {
        let mut guard = self.engine.write()?;
        prune_terminal_tasks_on_state(&mut guard.core, tenant.tenant().as_str(), now, retention_ms)
    }

    fn checkpoint_progress(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        payload_json: &str,
        event_payload_json: &str,
        now: Timestamp,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let mut guard = self.engine.write()?;
        checkpoint_progress_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            payload_json,
            event_payload_json,
            now,
        )
    }
}

impl TaskStore for SurrealContextStore {
    fn put_task(
        &self,
        tenant: &TenantScope,
        record: &TaskRecord,
        event: &TaskEventRecord,
    ) -> Result<(), StoreError> {
        let mut guard = self.engine.write()?;
        put_task_on_state(&mut guard.core, tenant.tenant().as_str(), record, event)
    }

    fn get_task(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> Result<Option<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(get_task_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            task_id,
        ))
    }

    fn events_from(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        from_seq: u64,
    ) -> Result<Vec<TaskEventRecord>, StoreError> {
        let guard = self.engine.read()?;
        events_from_on_state(&guard.core, tenant.tenant().as_str(), task_id, from_seq)
    }

    fn renew_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let mut guard = self.engine.write()?;
        renew_lease_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            expires_at,
        )
    }

    fn transition_task(
        &self,
        tenant: &TenantScope,
        req: &TaskTransitionRequest,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let mut guard = self.engine.write()?;
        transition_task_on_state(&mut guard.core, tenant.tenant().as_str(), req)
    }

    fn list_tasks(
        &self,
        tenant: &TenantScope,
        filter: &TaskQueryFilter,
    ) -> Result<Vec<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(list_tasks_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            filter,
        ))
    }

    fn claim_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let mut guard = self.engine.write()?;
        Ok(claim_lease_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            now,
            expires_at,
        )?
        .claimed)
    }

    fn list_recoverable_tasks(&self, tenant: &TenantScope) -> Result<Vec<TaskRecord>, StoreError> {
        let guard = self.engine.read()?;
        Ok(list_recoverable_tasks_on_state(
            &guard.core,
            tenant.tenant().as_str(),
        ))
    }

    fn expire_stale_approvals(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        approval_ttl_ms: i64,
    ) -> Result<Vec<(TaskRecord, TaskEventRecord)>, StoreError> {
        let mut guard = self.engine.write()?;
        expire_stale_approvals_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            now,
            approval_ttl_ms,
        )
    }

    fn prune_terminal_tasks(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        retention_ms: i64,
    ) -> Result<usize, StoreError> {
        let mut guard = self.engine.write()?;
        prune_terminal_tasks_on_state(&mut guard.core, tenant.tenant().as_str(), now, retention_ms)
    }

    fn checkpoint_progress(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        payload_json: &str,
        event_payload_json: &str,
        now: Timestamp,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let mut guard = self.engine.write()?;
        checkpoint_progress_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            task_id,
            worker_id,
            payload_json,
            event_payload_json,
            now,
        )
    }
}
