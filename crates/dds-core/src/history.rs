// Copyright 2026 Kurt Schwehr & Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded DDS 1.4 instance & sample `HistoryCache` enforcing `HistoryQos`,
//! `ResourceLimitsQos`, `LifespanQos`, `TimeBasedFilterQos`, `OwnershipQos`,
//! `DestinationOrderQos`, and `SampleStateMask` / `ViewStateMask` / `InstanceStateMask`.

#![forbid(unsafe_code)]

use dds_primitives::{
    DdsResult, DestinationOrderKind, DestinationOrderQos, Duration, Guid, HistoryKind, HistoryQos,
    InstanceHandle, InstanceStateMask, LifespanQos, OwnershipKind, OwnershipQos,
    ReaderDataLifecycleQos, ResourceLimitsQos, ReturnCode, SampleRejectedStatusKind,
    SampleStateMask, SequenceNumber, Time, TimeBasedFilterQos, ViewStateMask,
    qos::LENGTH_UNLIMITED,
};
use std::collections::{BTreeMap, VecDeque};

/// Normative DDS 1.4 `SampleInfo` metadata associated with each stored/delivered sample.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SampleInfo {
    pub sample_state: SampleStateMask,
    pub view_state: ViewStateMask,
    pub instance_state: InstanceStateMask,
    pub source_timestamp: Time,
    pub reception_timestamp: Time,
    pub instance_handle: InstanceHandle,
    pub publication_handle: InstanceHandle,
    pub disposed_generation_count: u32,
    pub no_writers_generation_count: u32,
    pub sample_rank: u32,
    pub generation_rank: u32,
    pub absolute_generation_rank: u32,
    pub valid_data: bool,
    pub writer_guid: Guid,
    pub sequence_number: SequenceNumber,
}

/// Stored serialized sample + DDS `SampleInfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistorySample {
    pub key: InstanceHandle,
    pub payload: Vec<u8>,
    pub info: SampleInfo,
    pub ownership_strength: i32,
}

/// Effective QoS configuration governing a [`HistoryCache`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HistoryConfig {
    pub history: HistoryQos,
    pub resource_limits: ResourceLimitsQos,
    pub lifespan: LifespanQos,
    pub time_based_filter: TimeBasedFilterQos,
    pub ownership: OwnershipQos,
    pub destination_order: DestinationOrderQos,
    pub reader_data_lifecycle: ReaderDataLifecycleQos,
}

fn validate_resource_limits(rl: ResourceLimitsQos) -> DdsResult<()> {
    for v in [
        rl.max_samples,
        rl.max_instances,
        rl.max_samples_per_instance,
    ] {
        if v != LENGTH_UNLIMITED && v <= 0 {
            return Err(ReturnCode::BadParameter);
        }
    }
    if rl.max_samples != LENGTH_UNLIMITED
        && rl.max_samples_per_instance != LENGTH_UNLIMITED
        && rl.max_samples_per_instance > rl.max_samples
    {
        return Err(ReturnCode::InconsistentPolicy);
    }
    Ok(())
}

impl HistoryConfig {
    fn config_limits(&self) -> ResourceLimitsQos {
        self.resource_limits
    }

    /// Validates history and resource-limit consistency.
    pub fn validate(&self) -> DdsResult<()> {
        if !self.lifespan.duration.is_valid()
            || !self.time_based_filter.minimum_separation.is_valid()
            || !self
                .reader_data_lifecycle
                .autopurge_nowriter_samples_delay
                .is_valid()
            || !self
                .reader_data_lifecycle
                .autopurge_disposed_samples_delay
                .is_valid()
        {
            return Err(ReturnCode::BadParameter);
        }
        validate_resource_limits(self.config_limits())?;
        if let HistoryKind::KeepLast = self.history.kind {
            if self.history.depth <= 0 {
                return Err(ReturnCode::BadParameter);
            }
            if self.resource_limits.max_samples_per_instance != LENGTH_UNLIMITED
                && self.history.depth > self.resource_limits.max_samples_per_instance
            {
                return Err(ReturnCode::InconsistentPolicy);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct InstanceEntry {
    view_state: ViewStateMask,
    instance_state: InstanceStateMask,
    disposed_gen: u32,
    no_writers_gen: u32,
    state_changed_at: Option<Time>,
    last_filter_reception_ts: Option<Time>,
    last_source_ts: Option<Time>,
    writers: BTreeMap<Guid, i32>,
    samples: VecDeque<HistorySample>,
}

impl InstanceEntry {
    fn new() -> Self {
        Self {
            view_state: ViewStateMask::NEW,
            instance_state: InstanceStateMask::ALIVE,
            disposed_gen: 0,
            no_writers_gen: 0,
            state_changed_at: None,
            last_filter_reception_ts: None,
            last_source_ts: None,
            writers: BTreeMap::new(),
            samples: VecDeque::new(),
        }
    }

    fn winning_writer(&self) -> Option<(Guid, i32)> {
        let mut best: Option<(Guid, i32)> = None;
        for (&guid, &strength) in &self.writers {
            match best {
                None => best = Some((guid, strength)),
                Some((b_guid, b_str)) => {
                    if strength > b_str
                        || (strength == b_str && guid.to_bytes() > b_guid.to_bytes())
                    {
                        best = Some((guid, strength));
                    }
                }
            }
        }
        best
    }
}

/// Bounded per-endpoint instance and sample cache implementing DDS 1.4 cache semantics.
#[derive(Clone, Debug)]
pub struct HistoryCache {
    config: HistoryConfig,
    instances: BTreeMap<InstanceHandle, InstanceEntry>,
    total_samples: usize,
    rejected_count: u64,
    last_rejected_reason: SampleRejectedStatusKind,
    lost_count: u64,
}

impl HistoryCache {
    /// Constructs a validated [`HistoryCache`].
    pub fn new(config: HistoryConfig) -> DdsResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            instances: BTreeMap::new(),
            total_samples: 0,
            rejected_count: 0,
            last_rejected_reason: SampleRejectedStatusKind::NotRejected,
            lost_count: 0,
        })
    }

    #[must_use]
    pub fn config(&self) -> &HistoryConfig {
        &self.config
    }

    #[must_use]
    pub fn total_samples(&self) -> usize {
        self.total_samples
    }

    #[must_use]
    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }

    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    #[must_use]
    pub fn last_rejected_reason(&self) -> SampleRejectedStatusKind {
        self.last_rejected_reason
    }

    #[must_use]
    pub fn lost_count(&self) -> u64 {
        self.lost_count
    }

    fn limit_reached(limit: i32, current: usize) -> bool {
        limit != LENGTH_UNLIMITED && current >= limit as usize
    }

    fn record_rejection(&mut self, reason: SampleRejectedStatusKind) -> SampleRejectedStatusKind {
        self.rejected_count = self.rejected_count.saturating_add(1);
        self.last_rejected_reason = reason;
        reason
    }

    fn ensure_instance(&mut self, key: InstanceHandle) -> Result<(), SampleRejectedStatusKind> {
        if !self.instances.contains_key(&key) {
            if Self::limit_reached(
                self.config.resource_limits.max_instances,
                self.instances.len(),
            ) {
                return Err(
                    self.record_rejection(SampleRejectedStatusKind::RejectedByInstancesLimit)
                );
            }
            self.instances.insert(key, InstanceEntry::new());
        }
        Ok(())
    }

    /// Registers an instance/writer association (`InstanceStateMask::ALIVE`).
    pub fn register_instance(
        &mut self,
        key: InstanceHandle,
        writer_guid: Guid,
        strength: i32,
    ) -> Result<(), SampleRejectedStatusKind> {
        self.ensure_instance(key)?;
        if let Some(entry) = self.instances.get_mut(&key) {
            Self::transition_to_alive(entry);
            entry.writers.insert(writer_guid, strength);
        }
        Ok(())
    }

    fn transition_to_alive(entry: &mut InstanceEntry) {
        if entry.instance_state == InstanceStateMask::NOT_ALIVE_DISPOSED {
            entry.disposed_gen = entry.disposed_gen.saturating_add(1);
            entry.view_state = ViewStateMask::NEW;
        } else if entry.instance_state == InstanceStateMask::NOT_ALIVE_NO_WRITERS {
            entry.no_writers_gen = entry.no_writers_gen.saturating_add(1);
            entry.view_state = ViewStateMask::NEW;
        }
        entry.instance_state = InstanceStateMask::ALIVE;
        entry.state_changed_at = None;
    }

    /// Inserts a serialized sample subject to Ownership, TimeBasedFilter, DestinationOrder,
    /// KeepLast eviction, and ResourceLimits.
    ///
    /// Returns `Ok(None)` if stored/filtered/superseded cleanly, or `Ok(Some(reason))` if
    /// rejected due to resource limits.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_sample(
        &mut self,
        key: InstanceHandle,
        payload: Vec<u8>,
        source_timestamp: Time,
        reception_timestamp: Time,
        writer_guid: Guid,
        ownership_strength: i32,
        sequence_number: SequenceNumber,
    ) -> DdsResult<Option<SampleRejectedStatusKind>> {
        self.insert_sample_checked(
            key,
            payload,
            source_timestamp,
            reception_timestamp,
            writer_guid,
            ownership_strength,
            sequence_number,
        )
        .map(|(_, reason)| reason)
    }

    /// Same as [`HistoryCache::insert_sample`], returning `(stored, rejection_reason)`.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_sample_checked(
        &mut self,
        key: InstanceHandle,
        payload: Vec<u8>,
        source_timestamp: Time,
        reception_timestamp: Time,
        writer_guid: Guid,
        ownership_strength: i32,
        sequence_number: SequenceNumber,
    ) -> DdsResult<(bool, Option<SampleRejectedStatusKind>)> {
        if !source_timestamp.is_valid() || !reception_timestamp.is_valid() {
            return Err(ReturnCode::BadParameter);
        }

        let keep_last_depth = match self.config.history.kind {
            HistoryKind::KeepLast => Some(self.config.history.depth as usize),
            HistoryKind::KeepAll => None,
        };
        let max_per_inst = self.config.resource_limits.max_samples_per_instance;
        let max_samples = self.config.resource_limits.max_samples;
        let ownership_kind = self.config.ownership.kind;
        let min_sep = self.config.time_based_filter.minimum_separation;
        let dest_order = self.config.destination_order.kind;

        if let Some(existing) = self.instances.get(&key) {
            if ownership_kind == OwnershipKind::Exclusive {
                // Prospective winner considering this writer's current ownership strength.
                let mut best = (writer_guid, ownership_strength);
                for (&g, &s) in &existing.writers {
                    if g == writer_guid {
                        continue;
                    }
                    if s > best.1 || (s == best.1 && g.to_bytes() > best.0.to_bytes()) {
                        best = (g, s);
                    }
                }
                if best.0 != writer_guid {
                    return Ok((false, None));
                }
            }
            if !min_sep.is_zero()
                && let Some(prev_rx) = existing.last_filter_reception_ts
                && elapsed_lt(prev_rx, reception_timestamp, min_sep)
            {
                return Ok((false, None));
            }
            if dest_order == DestinationOrderKind::BySourceTimestamp
                && let Some(last_src) = existing.last_source_ts
                && time_lt(source_timestamp, last_src)
            {
                self.lost_count = self.lost_count.saturating_add(1);
                return Ok((false, None));
            }
        } else if Self::limit_reached(
            self.config.resource_limits.max_instances,
            self.instances.len(),
        ) {
            return Ok((
                false,
                Some(self.record_rejection(SampleRejectedStatusKind::RejectedByInstancesLimit)),
            ));
        }

        let cur_per_inst = self.instances.get(&key).map_or(0, |e| e.samples.len());
        let will_evict = keep_last_depth.is_some_and(|d| cur_per_inst >= d && cur_per_inst > 0);
        let eff_per_inst = if will_evict {
            cur_per_inst - 1
        } else {
            cur_per_inst
        };
        let eff_total = if will_evict {
            self.total_samples.saturating_sub(1)
        } else {
            self.total_samples
        };

        if Self::limit_reached(max_per_inst, eff_per_inst) {
            return Ok((
                false,
                Some(
                    self.record_rejection(
                        SampleRejectedStatusKind::RejectedBySamplesPerInstanceLimit,
                    ),
                ),
            ));
        }
        if Self::limit_reached(max_samples, eff_total) {
            return Ok((
                false,
                Some(self.record_rejection(SampleRejectedStatusKind::RejectedBySamplesLimit)),
            ));
        }

        self.ensure_instance(key).map_err(|_| ReturnCode::Error)?;
        let Some(entry) = self.instances.get_mut(&key) else {
            return Err(ReturnCode::Error);
        };
        Self::transition_to_alive(entry);
        entry.writers.insert(writer_guid, ownership_strength);

        if will_evict && let Some(evicted) = entry.samples.pop_front() {
            self.total_samples = self.total_samples.saturating_sub(1);
            if evicted.info.sample_state == SampleStateMask::NOT_READ {
                self.lost_count = self.lost_count.saturating_add(1);
            }
        }

        entry.last_filter_reception_ts = Some(reception_timestamp);
        if dest_order == DestinationOrderKind::BySourceTimestamp {
            entry.last_source_ts = Some(source_timestamp);
        }

        let sample = HistorySample {
            key,
            payload,
            info: SampleInfo {
                sample_state: SampleStateMask::NOT_READ,
                view_state: entry.view_state,
                instance_state: entry.instance_state,
                source_timestamp,
                reception_timestamp,
                instance_handle: key,
                publication_handle: InstanceHandle::from_guid(writer_guid),
                disposed_generation_count: entry.disposed_gen,
                no_writers_generation_count: entry.no_writers_gen,
                sample_rank: 0,
                generation_rank: 0,
                absolute_generation_rank: 0,
                valid_data: true,
                writer_guid,
                sequence_number,
            },
            ownership_strength,
        };
        entry.samples.push_back(sample);
        self.total_samples += 1;
        Ok((true, None))
    }

    fn push_lifecycle_sample(
        entry: &mut InstanceEntry,
        key: InstanceHandle,
        writer_guid: Guid,
        timestamp: Time,
        total_samples: &mut usize,
        max_per_inst: i32,
        max_samples: i32,
    ) {
        if entry.samples.is_empty()
            && !Self::limit_reached(max_per_inst, 0)
            && !Self::limit_reached(max_samples, *total_samples)
        {
            entry.samples.push_back(HistorySample {
                key,
                payload: Vec::new(),
                info: SampleInfo {
                    sample_state: SampleStateMask::NOT_READ,
                    view_state: entry.view_state,
                    instance_state: entry.instance_state,
                    source_timestamp: timestamp,
                    reception_timestamp: timestamp,
                    instance_handle: key,
                    publication_handle: InstanceHandle::from_guid(writer_guid),
                    disposed_generation_count: entry.disposed_gen,
                    no_writers_generation_count: entry.no_writers_gen,
                    sample_rank: 0,
                    generation_rank: 0,
                    absolute_generation_rank: 0,
                    valid_data: false,
                    writer_guid,
                    sequence_number: SequenceNumber::ZERO,
                },
                ownership_strength: 0,
            });
            *total_samples += 1;
        }
    }

    /// Marks an instance as `NOT_ALIVE_DISPOSED` subject to `OwnershipQos::Exclusive`.
    pub fn dispose_instance(
        &mut self,
        key: InstanceHandle,
        writer_guid: Guid,
        timestamp: Time,
    ) -> DdsResult<bool> {
        if !timestamp.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let max_per_inst = self.config.resource_limits.max_samples_per_instance;
        let max_samples = self.config.resource_limits.max_samples;
        let exclusive = self.config.ownership.kind == OwnershipKind::Exclusive;
        let Some(entry) = self.instances.get_mut(&key) else {
            return Ok(false);
        };
        if exclusive
            && let Some((winner, _)) = entry.winning_writer()
            && winner != writer_guid
        {
            return Ok(false);
        }
        entry.instance_state = InstanceStateMask::NOT_ALIVE_DISPOSED;
        entry.state_changed_at = Some(timestamp);
        for s in &mut entry.samples {
            s.info.instance_state = InstanceStateMask::NOT_ALIVE_DISPOSED;
        }
        Self::push_lifecycle_sample(
            entry,
            key,
            writer_guid,
            timestamp,
            &mut self.total_samples,
            max_per_inst,
            max_samples,
        );
        Ok(true)
    }

    /// Unregisters `writer_guid` from `key`, transitioning to `NOT_ALIVE_NO_WRITERS` if no alive writers remain.
    pub fn unregister_writer(
        &mut self,
        key: InstanceHandle,
        writer_guid: Guid,
        timestamp: Time,
    ) -> DdsResult<()> {
        if !timestamp.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let max_per_inst = self.config.resource_limits.max_samples_per_instance;
        let max_samples = self.config.resource_limits.max_samples;
        if let Some(entry) = self.instances.get_mut(&key) {
            entry.writers.remove(&writer_guid);
            if entry.writers.is_empty() && entry.instance_state == InstanceStateMask::ALIVE {
                entry.instance_state = InstanceStateMask::NOT_ALIVE_NO_WRITERS;
                entry.state_changed_at = Some(timestamp);
                for s in &mut entry.samples {
                    s.info.instance_state = InstanceStateMask::NOT_ALIVE_NO_WRITERS;
                }
                Self::push_lifecycle_sample(
                    entry,
                    key,
                    writer_guid,
                    timestamp,
                    &mut self.total_samples,
                    max_per_inst,
                    max_samples,
                );
            }
        }
        Ok(())
    }

    /// Unregisters `writer_guid` across all known instances (e.g. liveliness lost).
    pub fn unregister_writer_all(&mut self, writer_guid: Guid, timestamp: Time) -> DdsResult<()> {
        if !timestamp.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let max_per_inst = self.config.resource_limits.max_samples_per_instance;
        let max_samples = self.config.resource_limits.max_samples;
        for (&key, entry) in &mut self.instances {
            entry.writers.remove(&writer_guid);
            if entry.writers.is_empty() && entry.instance_state == InstanceStateMask::ALIVE {
                entry.instance_state = InstanceStateMask::NOT_ALIVE_NO_WRITERS;
                entry.state_changed_at = Some(timestamp);
                for s in &mut entry.samples {
                    s.info.instance_state = InstanceStateMask::NOT_ALIVE_NO_WRITERS;
                }
                Self::push_lifecycle_sample(
                    entry,
                    key,
                    writer_guid,
                    timestamp,
                    &mut self.total_samples,
                    max_per_inst,
                    max_samples,
                );
            }
        }
        Ok(())
    }

    /// Evicts expired samples (`LifespanQos`) and autopurges empty/old non-alive instances (`ReaderDataLifecycleQos`).
    pub fn purge(&mut self, now: Time) -> DdsResult<usize> {
        if !now.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let lifespan = self.config.lifespan.duration;
        let nowriter_delay = self
            .config
            .reader_data_lifecycle
            .autopurge_nowriter_samples_delay;
        let disposed_delay = self
            .config
            .reader_data_lifecycle
            .autopurge_disposed_samples_delay;
        let mut evicted = 0usize;
        let mut to_remove = Vec::new();

        for (&key, entry) in &mut self.instances {
            if !lifespan.is_infinite() {
                let before = entry.samples.len();
                entry
                    .samples
                    .retain(|s| elapsed_lt(s.info.source_timestamp, now, lifespan));
                let diff = before - entry.samples.len();
                evicted += diff;
                self.total_samples = self.total_samples.saturating_sub(diff);
            }

            let delay = if entry.instance_state == InstanceStateMask::NOT_ALIVE_NO_WRITERS {
                Some(nowriter_delay)
            } else if entry.instance_state == InstanceStateMask::NOT_ALIVE_DISPOSED {
                Some(disposed_delay)
            } else {
                None
            };

            if let (Some(d), Some(changed)) = (delay, entry.state_changed_at)
                && !d.is_infinite()
                && !elapsed_lt(changed, now, d)
            {
                evicted += entry.samples.len();
                self.total_samples = self.total_samples.saturating_sub(entry.samples.len());
                entry.samples.clear();
                to_remove.push(key);
            }
        }
        for key in to_remove {
            self.instances.remove(&key);
        }
        Ok(evicted)
    }

    fn assign_returned_ranks(
        slice: &mut [HistorySample],
        current_disposed: u32,
        current_nowriters: u32,
    ) {
        let Some(mrsic) = slice.last() else {
            return;
        };
        let mrsic_gen = mrsic
            .info
            .disposed_generation_count
            .saturating_add(mrsic.info.no_writers_generation_count);
        let cur_total_gen = current_disposed.saturating_add(current_nowriters);
        let m = slice.len();
        for (k, item) in slice.iter_mut().enumerate() {
            let s_gen = item
                .info
                .disposed_generation_count
                .saturating_add(item.info.no_writers_generation_count);
            item.info.sample_rank = u32::try_from(m - 1 - k).unwrap_or(u32::MAX);
            item.info.generation_rank = mrsic_gen.saturating_sub(s_gen);
            item.info.absolute_generation_rank = cur_total_gen.saturating_sub(s_gen);
        }
    }

    /// Non-destructive DDS `read` matching `SampleStateMask`, `ViewStateMask`, and `InstanceStateMask`.
    pub fn read(
        &mut self,
        sample_mask: SampleStateMask,
        view_mask: ViewStateMask,
        instance_mask: InstanceStateMask,
        max_samples: usize,
    ) -> Vec<HistorySample> {
        let mut out = Vec::new();
        for entry in self.instances.values_mut() {
            if !instance_mask.matches(entry.instance_state) || !view_mask.matches(entry.view_state)
            {
                continue;
            }
            let snapshot_view = entry.view_state;
            let current_disposed = entry.disposed_gen;
            let current_nowriters = entry.no_writers_gen;
            let inst_start = out.len();
            for s in &mut entry.samples {
                if out.len() >= max_samples {
                    break;
                }
                if sample_mask.matches(s.info.sample_state) {
                    let mut cloned = s.clone();
                    cloned.info.view_state = snapshot_view;
                    cloned.info.instance_state = entry.instance_state;
                    s.info.sample_state = SampleStateMask::READ;
                    out.push(cloned);
                }
            }
            if out.len() > inst_start {
                Self::assign_returned_ranks(
                    &mut out[inst_start..],
                    current_disposed,
                    current_nowriters,
                );
                entry.view_state = ViewStateMask::NOT_NEW;
            }
            if out.len() >= max_samples {
                break;
            }
        }
        out
    }

    /// Destructive DDS `take` removing and returning matching samples and reclaiming dead instances.
    pub fn take(
        &mut self,
        sample_mask: SampleStateMask,
        view_mask: ViewStateMask,
        instance_mask: InstanceStateMask,
        max_samples: usize,
    ) -> Vec<HistorySample> {
        let mut out = Vec::new();
        let mut reclaim_keys = Vec::new();
        for (&key, entry) in &mut self.instances {
            if !instance_mask.matches(entry.instance_state) || !view_mask.matches(entry.view_state)
            {
                continue;
            }
            let snapshot_view = entry.view_state;
            let current_disposed = entry.disposed_gen;
            let current_nowriters = entry.no_writers_gen;
            let inst_start = out.len();
            let mut remaining = VecDeque::with_capacity(entry.samples.len());
            for mut s in entry.samples.drain(..) {
                if out.len() < max_samples && sample_mask.matches(s.info.sample_state) {
                    s.info.view_state = snapshot_view;
                    s.info.instance_state = entry.instance_state;
                    self.total_samples = self.total_samples.saturating_sub(1);
                    out.push(s);
                } else {
                    remaining.push_back(s);
                }
            }
            entry.samples = remaining;
            if out.len() > inst_start {
                Self::assign_returned_ranks(
                    &mut out[inst_start..],
                    current_disposed,
                    current_nowriters,
                );
                entry.view_state = ViewStateMask::NOT_NEW;
            }
            if entry.samples.is_empty()
                && entry.writers.is_empty()
                && entry.instance_state != InstanceStateMask::ALIVE
            {
                reclaim_keys.push(key);
            }
        }
        for key in reclaim_keys {
            self.instances.remove(&key);
        }
        out
    }

    /// Peeks the oldest sample matching `ANY` masks without mutating sample/view states.
    #[must_use]
    pub fn peek_next_any(&self) -> Option<&HistorySample> {
        self.instances
            .values()
            .find_map(|entry| entry.samples.front())
    }

    /// Peeks all samples matching the given masks without mutating sample/view states.
    #[must_use]
    pub fn peek_matching_samples(
        &self,
        sample_mask: SampleStateMask,
        view_mask: ViewStateMask,
        instance_mask: InstanceStateMask,
    ) -> Vec<&HistorySample> {
        let mut matched = Vec::new();
        for entry in self.instances.values() {
            if !instance_mask.matches(entry.instance_state) || !view_mask.matches(entry.view_state)
            {
                continue;
            }
            for s in &entry.samples {
                if sample_mask.matches(s.info.sample_state) {
                    matched.push(s);
                }
            }
        }
        matched
    }

    /// Checks whether at least one sample matches the given masks without mutating state.
    #[must_use]
    pub fn has_matching_sample(
        &self,
        sample_mask: SampleStateMask,
        view_mask: ViewStateMask,
        instance_mask: InstanceStateMask,
    ) -> bool {
        self.instances.values().any(|entry| {
            instance_mask.matches(entry.instance_state)
                && view_mask.matches(entry.view_state)
                && entry
                    .samples
                    .iter()
                    .any(|s| sample_mask.matches(s.info.sample_state))
        })
    }
}

fn time_lt(a: Time, b: Time) -> bool {
    a.sec < b.sec || (a.sec == b.sec && a.nanosec < b.nanosec)
}

fn elapsed_lt(start: Time, end: Time, threshold: Duration) -> bool {
    if threshold.is_infinite() {
        return true;
    }
    let start_ns = (start.sec as i128) * 1_000_000_000 + (start.nanosec as i128);
    let end_ns = (end.sec as i128) * 1_000_000_000 + (end.nanosec as i128);
    let thr_ns = threshold.to_nanos().map_or(i128::MAX, i128::from);
    end_ns.saturating_sub(start_ns) < thr_ns
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_primitives::{EntityId, GuidPrefix, OwnershipStrengthQos};

    fn make_guid(tag: u8) -> Guid {
        Guid::new(
            GuidPrefix([tag; 12]),
            EntityId::from_key_and_kind([0, 0, tag], EntityId::KIND_USER_WRITER_WITH_KEY),
        )
    }

    #[test]
    fn keep_last_ownership_and_read_take() {
        let cfg = HistoryConfig {
            history: HistoryQos {
                kind: HistoryKind::KeepLast,
                depth: 2,
            },
            ownership: OwnershipQos {
                kind: OwnershipKind::Exclusive,
            },
            ..Default::default()
        };
        let mut cache = HistoryCache::new(cfg).unwrap();
        let key = InstanceHandle([1u8; 16]);
        let w_low = make_guid(1);
        let w_high = make_guid(2);
        let t0 = Time::new(10, 0).unwrap();

        assert!(
            cache
                .insert_sample(key, vec![1], t0, t0, w_low, 5, SequenceNumber::from_i64(1))
                .unwrap()
                .is_none()
        );
        // Stronger writer wins and evicts nothing yet (depth=2)
        assert!(
            cache
                .insert_sample(
                    key,
                    vec![2],
                    t0,
                    t0,
                    w_high,
                    20,
                    SequenceNumber::from_i64(2)
                )
                .unwrap()
                .is_none()
        );
        // Weaker writer suppressed under Exclusive ownership
        assert!(
            cache
                .insert_sample(key, vec![3], t0, t0, w_low, 5, SequenceNumber::from_i64(3))
                .unwrap()
                .is_none()
        );
        assert_eq!(cache.total_samples(), 2);

        // Next sample from w_high evicts oldest unread sample -> increments lost_count
        assert!(
            cache
                .insert_sample(
                    key,
                    vec![4],
                    t0,
                    t0,
                    w_high,
                    20,
                    SequenceNumber::from_i64(4)
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(cache.total_samples(), 2);
        assert_eq!(cache.lost_count(), 1);

        assert!(cache.has_matching_sample(
            SampleStateMask::NOT_READ,
            ViewStateMask::ANY,
            InstanceStateMask::ANY
        ));
        let read1 = cache.read(
            SampleStateMask::NOT_READ,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(read1.len(), 2);
        assert_eq!(read1[0].payload, vec![2]);
        assert_eq!(read1[0].info.sample_rank, 1);
        assert_eq!(read1[1].info.sample_rank, 0);
        // Samples are now READ
        assert!(!cache.has_matching_sample(
            SampleStateMask::NOT_READ,
            ViewStateMask::ANY,
            InstanceStateMask::ANY
        ));

        let taken = cache.take(
            SampleStateMask::READ,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(taken.len(), 2);
        assert_eq!(cache.total_samples(), 0);
    }

    #[test]
    fn resource_limits_keep_all_time_filter_and_dest_order() {
        let cfg = HistoryConfig {
            history: HistoryQos {
                kind: HistoryKind::KeepAll,
                depth: 1,
            },
            resource_limits: ResourceLimitsQos {
                max_samples: 3,
                max_instances: 2,
                max_samples_per_instance: 2,
            },
            time_based_filter: TimeBasedFilterQos {
                minimum_separation: Duration::new(1, 0).unwrap(),
            },
            destination_order: DestinationOrderQos {
                kind: DestinationOrderKind::BySourceTimestamp,
            },
            ..Default::default()
        };
        let mut cache = HistoryCache::new(cfg).unwrap();
        let w = make_guid(10);
        let k1 = InstanceHandle([1u8; 16]);
        let k2 = InstanceHandle([2u8; 16]);
        let k3 = InstanceHandle([3u8; 16]);

        let t1 = Time::new(1, 0).unwrap();
        let t1_half = Time::new(1, 500_000_000).unwrap();
        let t2 = Time::new(2, 0).unwrap();
        let t3 = Time::new(3, 0).unwrap();

        assert!(
            cache
                .insert_sample(k1, vec![1], t2, t1, w, 0, SequenceNumber::from_i64(1))
                .unwrap()
                .is_none()
        );
        // Filtered by minimum_separation (< 1s)
        assert!(
            cache
                .insert_sample(k1, vec![9], t2, t1_half, w, 0, SequenceNumber::from_i64(2))
                .unwrap()
                .is_none()
        );
        assert_eq!(cache.total_samples(), 1);
        // Rejected by DestinationOrder::BySourceTimestamp (t1 < t2)
        assert!(
            cache
                .insert_sample(k1, vec![8], t1, t2, w, 0, SequenceNumber::from_i64(3))
                .unwrap()
                .is_none()
        );
        assert_eq!(cache.lost_count(), 1);

        // Second valid sample on k1 fits max_samples_per_instance=2
        assert!(
            cache
                .insert_sample(k1, vec![2], t2, t2, w, 0, SequenceNumber::from_i64(4))
                .unwrap()
                .is_none()
        );
        // Third hits per-instance limit
        assert_eq!(
            cache
                .insert_sample(k1, vec![3], t3, t3, w, 0, SequenceNumber::from_i64(5))
                .unwrap(),
            Some(SampleRejectedStatusKind::RejectedBySamplesPerInstanceLimit)
        );
        assert_eq!(cache.rejected_count(), 1);
        assert_eq!(
            cache.last_rejected_reason(),
            SampleRejectedStatusKind::RejectedBySamplesPerInstanceLimit
        );

        // Fill max_samples=3 via k2, next hits max_samples limit
        assert!(
            cache
                .insert_sample(k2, vec![1], t1, t1, w, 0, SequenceNumber::from_i64(1))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            cache
                .insert_sample(k2, vec![2], t2, t2, w, 0, SequenceNumber::from_i64(2))
                .unwrap(),
            Some(SampleRejectedStatusKind::RejectedBySamplesLimit)
        );
        // New k3 hits max_instances=2
        assert_eq!(
            cache
                .insert_sample(k3, vec![1], t1, t1, w, 0, SequenceNumber::from_i64(1))
                .unwrap(),
            Some(SampleRejectedStatusKind::RejectedByInstancesLimit)
        );
    }

    #[test]
    fn lifespan_dispose_unregister_and_autopurge() {
        let cfg = HistoryConfig {
            lifespan: LifespanQos {
                duration: Duration::new(5, 0).unwrap(),
            },
            reader_data_lifecycle: ReaderDataLifecycleQos {
                autopurge_nowriter_samples_delay: Duration::new(2, 0).unwrap(),
                autopurge_disposed_samples_delay: Duration::new(3, 0).unwrap(),
            },
            ..Default::default()
        };
        let mut cache = HistoryCache::new(cfg).unwrap();
        let w = make_guid(7);
        let k1 = InstanceHandle([10u8; 16]);
        let k2 = InstanceHandle([20u8; 16]);
        let _ = OwnershipStrengthQos { value: 1 };

        cache.register_instance(k1, w, 1).unwrap();
        cache
            .insert_sample(
                k1,
                vec![1],
                Time::ZERO,
                Time::ZERO,
                w,
                1,
                SequenceNumber::ONE,
            )
            .unwrap();
        cache
            .unregister_writer(k1, w, Time::new(1, 0).unwrap())
            .unwrap();
        // Re-emerging increments no_writers_generation_count
        cache
            .insert_sample(
                k1,
                vec![2],
                Time::new(2, 0).unwrap(),
                Time::new(2, 0).unwrap(),
                w,
                1,
                SequenceNumber::from_i64(2),
            )
            .unwrap();
        assert_eq!(
            cache.read(
                SampleStateMask::ANY,
                ViewStateMask::ANY,
                InstanceStateMask::ANY,
                10
            )[0]
            .info
            .no_writers_generation_count,
            1
        );

        cache
            .dispose_instance(k1, w, Time::new(3, 0).unwrap())
            .unwrap();
        cache
            .insert_sample(
                k2,
                vec![5],
                Time::new(1, 0).unwrap(),
                Time::new(1, 0).unwrap(),
                w,
                1,
                SequenceNumber::from_i64(3),
            )
            .unwrap();
        cache
            .unregister_writer_all(w, Time::new(3, 0).unwrap())
            .unwrap();

        // Purge at t=6 expires k1's t=2 sample (6-2 < 5 false) AND autopurges k1 (disposed delay 3) & k2 (nowriter delay 2)
        let purged = cache.purge(Time::new(6, 0).unwrap()).unwrap();
        assert!(purged >= 2);
        assert_eq!(cache.instance_count(), 0);
        assert_eq!(cache.total_samples(), 0);
    }

    #[test]
    fn validation_and_error_paths() {
        let mut bad = HistoryConfig::default();
        bad.history.depth = 0;
        assert_eq!(
            HistoryCache::new(bad).unwrap_err(),
            ReturnCode::BadParameter
        );

        let mut incons = HistoryConfig::default();
        incons.history.depth = 10;
        incons.resource_limits.max_samples_per_instance = 2;
        assert_eq!(
            HistoryCache::new(incons).unwrap_err(),
            ReturnCode::InconsistentPolicy
        );

        let mut bad_dur = HistoryConfig::default();
        bad_dur.lifespan.duration = Duration {
            sec: -5,
            nanosec: 0,
        };
        assert_eq!(
            HistoryCache::new(bad_dur).unwrap_err(),
            ReturnCode::BadParameter
        );

        let mut ok_cache = HistoryCache::new(HistoryConfig::default()).unwrap();
        assert_eq!(ok_cache.config().history.depth, 1);
        let k = InstanceHandle([1u8; 16]);
        let g = make_guid(1);
        assert_eq!(
            ok_cache.insert_sample(
                k,
                vec![],
                Time::INVALID,
                Time::ZERO,
                g,
                0,
                SequenceNumber::ONE
            ),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            ok_cache.dispose_instance(k, g, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            ok_cache.unregister_writer(k, g, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            ok_cache.unregister_writer_all(g, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(ok_cache.purge(Time::INVALID), Err(ReturnCode::BadParameter));
    }

    #[test]
    fn edge_cases_tiebreaker_ranks_limits_and_infinite_purge() {
        let mut zero_lim = HistoryConfig::default();
        zero_lim.resource_limits.max_samples = 0;
        assert_eq!(
            HistoryCache::new(zero_lim).unwrap_err(),
            ReturnCode::BadParameter
        );

        let mut bad_lim = HistoryConfig::default();
        bad_lim.resource_limits.max_samples = 2;
        bad_lim.resource_limits.max_samples_per_instance = 5;
        assert_eq!(
            HistoryCache::new(bad_lim).unwrap_err(),
            ReturnCode::InconsistentPolicy
        );

        let mut cfg = HistoryConfig::default();
        cfg.ownership.kind = OwnershipKind::Exclusive;
        cfg.history.depth = 3;
        let mut cache = HistoryCache::new(cfg).unwrap();
        let k = InstanceHandle([5u8; 16]);
        let w1 = make_guid(1);
        let w2 = make_guid(2); // higher GUID bytes wins equal-strength tie
        let t0 = Time::new(1, 0).unwrap();

        cache
            .insert_sample(k, vec![1], t0, t0, w1, 10, SequenceNumber::ONE)
            .unwrap();
        cache
            .insert_sample(k, vec![2], t0, t0, w2, 10, SequenceNumber::from_i64(2))
            .unwrap();
        cache.dispose_instance(k, w2, t0).unwrap();
        // Re-emerging increments disposed_generation_count
        cache
            .insert_sample(k, vec![3], t0, t0, w2, 10, SequenceNumber::from_i64(3))
            .unwrap();
        // Purge with INFINITE lifespan keeps samples
        assert_eq!(cache.purge(Time::new(100, 0).unwrap()).unwrap(), 0);
        assert_eq!(
            cache.last_rejected_reason(),
            SampleRejectedStatusKind::NotRejected
        );

        // Read/take partial with max_samples = 1 + skipped instance mask
        assert_eq!(
            cache
                .read(
                    SampleStateMask::ANY,
                    ViewStateMask::ANY,
                    InstanceStateMask::NOT_ALIVE,
                    5
                )
                .len(),
            0
        );
        assert_eq!(
            cache
                .take(
                    SampleStateMask::ANY,
                    ViewStateMask::ANY,
                    InstanceStateMask::NOT_ALIVE,
                    5
                )
                .len(),
            0
        );
        let r1 = cache.read(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ALIVE,
            1,
        );
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].info.absolute_generation_rank, 1);
        let t1 = cache.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ALIVE,
            1,
        );
        assert_eq!(t1.len(), 1);
        assert_eq!(cache.total_samples(), 2);

        // Infinite TimeBasedFilter threshold suppresses second sample via elapsed_lt infinite branch
        let mut inf_cfg = HistoryConfig::default();
        inf_cfg.time_based_filter.minimum_separation = Duration::INFINITE;
        let mut inf_cache = HistoryCache::new(inf_cfg).unwrap();
        inf_cache
            .insert_sample(k, vec![1], t0, t0, w1, 0, SequenceNumber::ONE)
            .unwrap();
        inf_cache
            .insert_sample(k, vec![2], t0, t0, w1, 0, SequenceNumber::from_i64(2))
            .unwrap();
        assert_eq!(inf_cache.total_samples(), 1);
        // Unregistering one of two explicitly registered writers keeps instance ALIVE
        inf_cache.register_instance(k, w2, 0).unwrap();
        inf_cache
            .insert_sample(k, vec![3], t0, t0, w2, 0, SequenceNumber::ONE)
            .unwrap();
        inf_cache.unregister_writer(k, w1, t0).unwrap();
        assert_eq!(
            inf_cache
                .read(
                    SampleStateMask::ANY,
                    ViewStateMask::ANY,
                    InstanceStateMask::ALIVE,
                    5,
                )
                .len(),
            1
        );
        // Dispose & unregister on unknown instance is a safe no-op
        let unknown_k = InstanceHandle([99u8; 16]);
        assert!(!inf_cache.dispose_instance(unknown_k, w1, t0).unwrap());
        inf_cache.unregister_writer(unknown_k, w1, t0).unwrap();

        // ViewState stays NEW across all samples of an instance in a single read/take,
        // rejected/superseded samples do not mutate instance/writers, and empty NOT_ALIVE instances reclaim
        let mut excl_cfg = HistoryConfig::default();
        excl_cfg.ownership.kind = OwnershipKind::Exclusive;
        excl_cfg.history.depth = 3;
        excl_cfg.resource_limits.max_samples = 2;
        excl_cfg.resource_limits.max_instances = 1;
        let mut h = HistoryCache::new(excl_cfg).unwrap();
        let k_a = InstanceHandle([71u8; 16]);
        let k_b = InstanceHandle([72u8; 16]);
        assert!(
            h.insert_sample_checked(k_a, vec![1], t0, t0, w2, 20, SequenceNumber::ONE)
                .unwrap()
                .0
        );
        // Stronger-vs-weaker writer check with NO prior entry mutation
        assert!(
            !h.insert_sample_checked(k_a, vec![99], t0, t0, w1, 5, SequenceNumber::from_i64(2))
                .unwrap()
                .0
        );
        assert!(!h.dispose_instance(k_a, w1, t0).unwrap()); // non-owner dispose ignored
        assert!(
            h.insert_sample_checked(k_a, vec![2], t0, t0, w2, 20, SequenceNumber::from_i64(3))
                .unwrap()
                .0
        );
        // max_instances=1 rejects k_b cleanly; max_samples=2 keeps rejected clean
        assert_eq!(
            h.insert_sample(k_b, vec![3], t0, t0, w2, 20, SequenceNumber::ONE)
                .unwrap(),
            Some(SampleRejectedStatusKind::RejectedByInstancesLimit)
        );
        let rd = h.read(
            SampleStateMask::ANY,
            ViewStateMask::NEW,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(rd.len(), 2);
        assert_eq!(rd[0].info.view_state, ViewStateMask::NEW);
        assert_eq!(rd[1].info.view_state, ViewStateMask::NEW);
        assert_eq!(rd[0].info.sample_rank, 1);
        assert_eq!(rd[1].info.sample_rank, 0);

        // Take all ALIVE samples, then dispose on empty instance -> metadata sample (valid_data=false), then unregister & reclaim
        let taken = h.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(taken.len(), 2);
        assert!(h.dispose_instance(k_a, w2, t0).unwrap());
        let meta = h.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(meta.len(), 1);
        assert!(!meta[0].info.valid_data);
        assert_eq!(
            meta[0].info.instance_state,
            InstanceStateMask::NOT_ALIVE_DISPOSED
        );
        assert_eq!(h.instance_count(), 1); // w2 still registered until unregistered
        h.unregister_writer(k_a, w2, t0).unwrap();
        let _ = h.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert_eq!(h.instance_count(), 0); // empty NOT_ALIVE reclaimed!
        h.register_instance(k_a, w2, 10).unwrap();
        assert_eq!(
            h.register_instance(k_b, w2, 10),
            Err(SampleRejectedStatusKind::RejectedByInstancesLimit)
        );
    }

    #[test]
    fn read_max_samples_tiebreak_eviction_and_re_alive_paths() {
        let mut cfg = HistoryConfig::default();
        cfg.ownership.kind = OwnershipKind::Exclusive;
        cfg.history.depth = 1;
        cfg.destination_order.kind = DestinationOrderKind::BySourceTimestamp;
        let mut h = HistoryCache::new(cfg).unwrap();
        let w1 = Guid::new(GuidPrefix([1u8; 12]), EntityId([0, 0, 1, 2]));
        let w2 = Guid::new(GuidPrefix([2u8; 12]), EntityId([0, 0, 1, 2]));
        let k_a = InstanceHandle([81u8; 16]);
        let k_b = InstanceHandle([82u8; 16]);
        let t0 = Time::new(10, 0).unwrap();
        let t1 = Time::new(11, 0).unwrap();

        // Equal ownership strength tiebreaker: higher GUID wins.
        assert!(
            h.insert_sample_checked(k_a, vec![1], t0, t0, w1, 10, SequenceNumber::ONE)
                .unwrap()
                .0
        );
        assert!(
            h.insert_sample_checked(k_a, vec![2], t1, t1, w2, 10, SequenceNumber::from_i64(2))
                .unwrap()
                .0
        );
        // Unread KeepLast(1) eviction increments lost_count; w1 now loses tiebreak.
        assert_eq!(h.lost_count(), 1);
        assert!(
            !h.insert_sample_checked(k_a, vec![9], t1, t1, w1, 10, SequenceNumber::from_i64(3))
                .unwrap()
                .0
        );

        // Second instance for multi-instance read(..., max_samples = 1) inner/outer breaks.
        assert!(
            h.insert_sample_checked(k_b, vec![3], t0, t0, w2, 10, SequenceNumber::ONE)
                .unwrap()
                .0
        );
        let rd1 = h.read(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            1,
        );
        assert_eq!(rd1.len(), 1);

        // Transition NOT_ALIVE_NO_WRITERS -> ALIVE via re-registration.
        h.unregister_writer(k_a, w1, t1).unwrap();
        h.unregister_writer(k_a, w2, t1).unwrap();
        h.register_instance(k_a, w2, 10).unwrap();
        let meta = h.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            10,
        );
        assert!(!meta.is_empty());
    }
}
