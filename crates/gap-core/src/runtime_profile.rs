//! High-throughput runtime topology, fast-path, and cross-request micro-batching configuration
//! (`ADR-051`..`ADR-053`, `OPS-059`, `RUN-101`, `RUN-105`, `RUN-107`, `RUN-108`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, check_range};
use crate::ring::WaitStrategy;

/// Default TCP listen backlog (`OPS-059`).
pub const DEFAULT_LISTEN_BACKLOG: u32 = 1024;

/// Default maximum cached validated operation templates in `OperationCache` (`RUN-107`).
pub const DEFAULT_OPERATION_CACHE_MAX_ENTRIES: u64 = 4_096;

/// Default coalescing window in microseconds for `MicroBatchCoalescer` (`RUN-105`).
pub const DEFAULT_MICRO_BATCH_WINDOW_US: u64 = 250;

/// Default maximum coalesced read batch size (`RUN-105`).
pub const DEFAULT_MICRO_BATCH_MAX_BATCH: usize = 64;

/// Default ring buffer capacity for `MicroBatchCoalescer` (`RUN-105`).
pub const DEFAULT_MICRO_BATCH_RING_CAPACITY: usize = 1_024;

/// Server listener and scheduler topology (`OPS-059`, `OPS-060`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeTopology {
    /// Standard Tokio multi-threaded work-stealing runtime (default).
    #[default]
    WorkStealing,
    /// Dedicated OS threads each running a `current_thread` Tokio runtime over `SO_REUSEPORT`.
    ThreadPerCore,
}

/// `[server.runtime]` Thread-per-Core, `SO_REUSEPORT`, `TCP_NODELAY`, and wait-strategy tuning
/// (`OPS-059`, `OPS-060`, `RUN-101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeProfileConfig {
    /// Scheduler topology (`work_stealing` default or `thread_per_core`).
    pub topology: RuntimeTopology,
    /// Explicit shard/thread count when `topology = "thread_per_core"` (`None` = host cores).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shards: Option<usize>,
    /// Wait strategy used by Disruptor audit/batch rings (`adaptive` default, `RUN-101`).
    pub wait_strategy: WaitStrategy,
    /// Enable `TCP_NODELAY` on accepted HTTP/gRPC client sockets (`true` default).
    pub tcp_nodelay: bool,
    /// Kernel socket listen backlog (`1..=65_535`, default `1024`).
    pub listen_backlog: u32,
}

impl Default for RuntimeProfileConfig {
    fn default() -> Self {
        Self {
            topology: RuntimeTopology::WorkStealing,
            shards: None,
            wait_strategy: WaitStrategy::Adaptive,
            tcp_nodelay: true,
            listen_backlog: DEFAULT_LISTEN_BACKLOG,
        }
    }
}

impl RuntimeProfileConfig {
    /// Resolves effective shard count (`>= 1`).
    #[must_use]
    pub fn effective_shards(&self) -> usize {
        self.shards.unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        })
    }

    /// Validates runtime profile constraints (`OPS-059`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `shards == Some(0)` or `listen_backlog == 0` or `> 65_535`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(shards) = self.shards {
            check_range("server.runtime.shards", shards, 1, 1024)?;
        }
        check_range(
            "server.runtime.listen_backlog",
            self.listen_backlog,
            1,
            65_535,
        )?;
        Ok(())
    }
}

/// `[gateway.fast_path]` Cedar-isolated `OperationCache` and pre-parse `ResponseCache` settings
/// (`RUN-107`, `RUN-108`, `OPS-059`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FastPathConfig {
    /// Enable bounded Cedar-isolated validated AST/operation cache (`true` default, `RUN-107`).
    pub operation_cache_enabled: bool,
    /// Maximum cached validated operations (`1..=1_000_000`, default `4_096`).
    pub operation_cache_max_entries: u64,
    /// Allow pre-parse `ResponseCache` lookup when `response_cache.enabled = true` (`true` default, `RUN-108`).
    pub pre_parse_response_cache: bool,
}

impl Default for FastPathConfig {
    fn default() -> Self {
        Self {
            operation_cache_enabled: true,
            operation_cache_max_entries: DEFAULT_OPERATION_CACHE_MAX_ENTRIES,
            pre_parse_response_cache: true,
        }
    }
}

impl FastPathConfig {
    /// Validates fast-path cache caps (`OPS-059`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `operation_cache_enabled` is true with zero max entries.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.operation_cache_enabled {
            check_range(
                "gateway.fast_path.operation_cache_max_entries",
                self.operation_cache_max_entries,
                1,
                1_000_000,
            )?;
        }
        Ok(())
    }
}

/// `[exec.micro_batch]` opt-in cross-request read `foreach` coalescing settings (`RUN-105`, `OPS-059`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MicroBatchConfig {
    /// Enable cross-request read coalescing (`false` default).
    pub enabled: bool,
    /// Coalescing accumulation window in microseconds (`1..=100_000`, default `250`).
    pub window_us: u64,
    /// Maximum queries coalesced per batch (`1..=4_096`, default `64`).
    pub max_batch: usize,
    /// Bounded MPSC ring capacity (`>= 2` and power of two, default `1_024`).
    pub ring_capacity: usize,
    /// Wait strategy used by the coalescer drain loop (`adaptive` default).
    pub wait_strategy: WaitStrategy,
}

impl Default for MicroBatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_us: DEFAULT_MICRO_BATCH_WINDOW_US,
            max_batch: DEFAULT_MICRO_BATCH_MAX_BATCH,
            ring_capacity: DEFAULT_MICRO_BATCH_RING_CAPACITY,
            wait_strategy: WaitStrategy::Adaptive,
        }
    }
}

impl MicroBatchConfig {
    /// Validates micro-batch coalescer ranges and ring power-of-two capacity (`OPS-059`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] on invalid bounds or non-power-of-two `ring_capacity`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        check_range("exec.micro_batch.window_us", self.window_us, 1, 100_000)?;
        check_range("exec.micro_batch.max_batch", self.max_batch, 1, 4_096)?;
        if self.ring_capacity < 2 || !self.ring_capacity.is_power_of_two() {
            return Err(ConfigError::Validation {
                field: "exec.micro_batch.ring_capacity",
                reason: "must be a power of two >= 2 (`RUN-100`, `OPS-059`)".to_owned(),
            });
        }
        Ok(())
    }
}

/// `[exec]` execution-plane tuning (`OPS-059`, `RUN-105`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ExecSectionConfig {
    /// Cross-request read coalescing configuration.
    #[serde(default)]
    pub micro_batch: MicroBatchConfig,
}
