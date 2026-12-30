use crate::configure::parse_pending_delete_time;
use serde::{Deserialize, Serialize};
use std::io;
use std::time::{Duration, SystemTime};

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RetentionPolicy {
    Time,
    OnDemand,
    Threshold,
    #[default]
    Hybrid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionSafety {
    pub protect_missing_root: bool,
    pub protect_modified_target: bool,
    pub require_mass_delete_approval: bool,
    pub max_delete_count: usize,
    pub max_delete_percent: u8,
}

impl Default for RetentionSafety {
    fn default() -> Self {
        Self {
            protect_missing_root: true,
            protect_modified_target: true,
            require_mass_delete_approval: true,
            max_delete_count: 100,
            max_delete_percent: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub enabled: bool,
    pub policy: RetentionPolicy,
    pub retention_time: String,
    pub minimum_retention_time: String,
    pub heartbeat_interval: String,
    pub disk_usage_limit: u8,
    pub disk_usage_target: u8,
    pub reserve_space: String,
    pub keep_last: usize,
    pub safety: RetentionSafety,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: RetentionPolicy::Hybrid,
            retention_time: "30d".into(),
            minimum_retention_time: "48h".into(),
            heartbeat_interval: "5m".into(),
            disk_usage_limit: 90,
            disk_usage_target: 80,
            reserve_space: "0B".into(),
            keep_last: 3,
            safety: RetentionSafety::default(),
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn duration(text: &str) -> io::Result<Duration> {
    if text.trim().is_empty() {
        return Err(invalid("empty retention duration"));
    }
    parse_pending_delete_time(Some(text)).map_err(|_| invalid(format!("invalid retention duration: {text}")))
}

fn bytes(text: &str) -> io::Result<u64> {
    let text = text.trim();
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let amount: u64 = text[..split].parse().map_err(|_| invalid("invalid reserve_space"))?;
    let factor = match text[split..].trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        "KIB" => 1 << 10,
        "MIB" => 1 << 20,
        "GIB" => 1 << 30,
        "TIB" => 1 << 40,
        _ => return Err(invalid("invalid reserve_space unit: use B, KB, MB, GB, TB or binary units")),
    };
    amount.checked_mul(factor).ok_or_else(|| invalid("reserve_space overflows u64"))
}

impl RetentionConfig {
    pub fn disabled() -> Self {
        Self { enabled: false, ..Self::default() }
    }

    pub fn validate(&self) -> io::Result<()> {
        let lifetime = duration(&self.retention_time)?;
        let minimum = duration(&self.minimum_retention_time)?;
        if self.policy == RetentionPolicy::Hybrid && minimum > lifetime {
            return Err(invalid("minimum_retention_time exceeds retention_time"));
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(86400)).contains(&duration(&self.heartbeat_interval)?) {
            return Err(invalid("heartbeat_interval must be between 1s and 1d"));
        }
        if self.disk_usage_limit > 100 || self.disk_usage_target >= self.disk_usage_limit {
            return Err(invalid("require disk_usage_target < disk_usage_limit <= 100"));
        }
        if self.keep_last == 0
            || self.safety.max_delete_count == 0
            || !(1..=100).contains(&self.safety.max_delete_percent)
        {
            return Err(invalid("keep_last and deletion limits must be positive; percentage must not exceed 100"));
        }
        if !self.safety.protect_missing_root || !self.safety.protect_modified_target {
            return Err(invalid("cannot disable missing-root or modified-target protection"));
        }
        bytes(&self.reserve_space)?;
        Ok(())
    }

    pub fn heartbeat(&self) -> Duration {
        duration(&self.heartbeat_interval).unwrap_or(Duration::from_secs(300))
    }

    pub fn mass_delete(&self, count: usize, tracked: usize) -> bool {
        let safety = &self.safety;
        // A percentage alone would require approval even for one file in a small project.
        safety.require_mass_delete_approval
            && (count > safety.max_delete_count
                || (tracked >= 10 && count as u128 * 100 > tracked as u128 * u128::from(safety.max_delete_percent)))
    }

    pub(crate) fn expired(&self, deleted_at: SystemTime, now: SystemTime) -> bool {
        matches!(self.policy, RetentionPolicy::Time | RetentionPolicy::Hybrid)
            && now
                .duration_since(deleted_at)
                .is_ok_and(|age| duration(&self.retention_time).is_ok_and(|limit| age >= limit))
    }

    pub(super) fn minimum(&self) -> io::Result<Duration> {
        match self.policy {
            RetentionPolicy::Hybrid | RetentionPolicy::OnDemand => duration(&self.minimum_retention_time),
            RetentionPolicy::Time | RetentionPolicy::Threshold => duration(&self.retention_time),
        }
    }

    pub(crate) fn threshold_goal(&self, space: Space) -> Option<u64> {
        if !self.enabled
            || !matches!(self.policy, RetentionPolicy::Threshold | RetentionPolicy::Hybrid)
            || space.total == 0
        {
            return None;
        }
        let used = u128::from(space.total.saturating_sub(space.available)) * 100;
        let total = u128::from(space.total);
        (used >= total * u128::from(self.disk_usage_limit))
            .then(|| space.total - (total * u128::from(self.disk_usage_target) / 100) as u64)
    }

    pub(crate) fn space_needed(&self, space: Space, incoming: u64) -> io::Result<u64> {
        if incoming == 0 {
            return Ok(0);
        }
        let amount =
            incoming.checked_add(bytes(&self.reserve_space)?).ok_or_else(|| invalid("requested space overflow"))?;
        if amount > space.total {
            return Err(full());
        }
        Ok(amount.saturating_sub(space.available))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Space {
    pub total: u64,
    pub available: u64,
}

pub(crate) struct Candidate {
    pub id: String,
    pub deleted_at: SystemTime,
    pub bytes: u64,
}

pub(super) fn full() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "not enough eligible space for staged data and reserve; protected files were retained",
    )
}

/// A pressure-triggered purge is only useful if it can actually admit the incoming file.
/// The caller must remeasure free space between removals (sparse files, hard links, quotas).
pub(crate) fn plan(
    config: &RetentionConfig,
    now: SystemTime,
    space: Option<Space>,
    incoming: u64,
    candidates: &[Candidate],
) -> io::Result<Vec<String>> {
    if !config.enabled {
        return Ok(Vec::new());
    }
    config.validate()?;
    let minimum = config.minimum()?;
    let lifetime = duration(&config.retention_time)?;
    let mut eligible = candidates
        .iter()
        .filter_map(|item| {
            let age = now.duration_since(item.deleted_at).ok()?;
            (age >= minimum).then_some((item, age))
        })
        .collect::<Vec<_>>();
    eligible.sort_by_key(|(item, _)| (item.deleted_at, &item.id));
    let required = space.map(|s| config.space_needed(s, incoming)).transpose()?.unwrap_or(0);
    let threshold =
        space.and_then(|s| config.threshold_goal(s).map(|goal| goal.saturating_sub(s.available))).unwrap_or(0);
    let demand =
        if matches!(config.policy, RetentionPolicy::OnDemand | RetentionPolicy::Hybrid) { required } else { 0 };
    let mut selected = Vec::new();
    let mut reclaimed = 0u64;
    for (item, age) in eligible {
        let expired = matches!(config.policy, RetentionPolicy::Time | RetentionPolicy::Hybrid) && age >= lifetime;
        if !expired && reclaimed >= demand.max(threshold) {
            break;
        }
        if !expired && item.bytes == 0 {
            continue;
        }
        selected.push(item.id.clone());
        reclaimed = reclaimed.saturating_add(item.bytes);
    }
    if reclaimed < required {
        return Err(full());
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(id: &str, hours: u64, bytes: u64) -> Candidate {
        Candidate { id: id.into(), deleted_at: SystemTime::UNIX_EPOCH + Duration::from_secs(hours * 3600), bytes }
    }
    const NOW: SystemTime = SystemTime::UNIX_EPOCH;

    #[test]
    fn time_counts_from_deletion_not_file_mtime() {
        let c = RetentionConfig { policy: RetentionPolicy::Time, retention_time: "48h".into(), ..Default::default() };
        let files = [entry("old", 0, 4), entry("new", 1, 20)];
        assert_eq!(plan(&c, NOW + Duration::from_secs(48 * 3600), None, 0, &files).unwrap(), ["old"]);
        assert!(plan(&c, NOW, None, 0, &files).unwrap().is_empty());
    }

    #[test]
    fn demand_is_oldest_first_and_does_not_purge_if_it_cannot_fit() {
        let c = RetentionConfig { policy: RetentionPolicy::OnDemand, reserve_space: "5B".into(), ..Default::default() };
        let files = [entry("later", 2, 40), entry("first", 0, 10), entry("next", 1, 12)];
        let s = Some(Space { total: 100, available: 10 });
        let now = NOW + Duration::from_secs(3 * 86400);
        assert!(plan(&c, NOW + Duration::from_secs(86400), s, 17, &files).is_err());
        assert!(plan(&c, now, s, 0, &files).unwrap().is_empty());
        assert_eq!(plan(&c, now, s, 17, &files).unwrap(), ["first", "next"]);
        assert_eq!(plan(&c, now, s, 70, &files).unwrap_err().kind(), io::ErrorKind::StorageFull);
    }

    #[test]
    fn safety_limits_do_not_overflow_or_bypass_a_missing_space_probe() {
        let c = RetentionConfig::default();
        assert!(c.mass_delete(101, 100000));
        assert!(c.mass_delete(3, 10));
        assert!(!c.mass_delete(2, 10));
        assert_eq!(bytes("5GB").unwrap(), 5_000_000_000);
        assert!(bytes("18446744073709551615TiB").is_err());
        assert!(RetentionConfig { disk_usage_target: 90, ..c.clone() }.validate().is_err());
        let s = Space { total: u64::MAX, available: 0 };
        assert!(c.threshold_goal(s).unwrap() > u64::MAX / 10);
        let now = NOW + Duration::from_secs(72 * 3600);
        assert!(plan(&c, now, None, 100, &[entry("not expired", 0, 100)]).unwrap().is_empty());
        assert_eq!(
            plan(&c, now, Some(Space { total: 100, available: 0 }), 1, &[entry("young", 71, 50), entry("old", 0, 20)])
                .unwrap(),
            ["old"]
        );
    }

    #[test]
    fn threshold_requires_age_and_stops_at_low_water_mark() {
        let mut c =
            RetentionConfig { policy: RetentionPolicy::Threshold, retention_time: "48h".into(), ..Default::default() };
        let files = [entry("a", 0, 4), entry("b", 1, 6), entry("c", 2, 4), entry("d", 71, 30)];
        let now = NOW + Duration::from_secs(72 * 3600);
        let s = |available| Some(Space { total: 100, available });
        assert!(plan(&c, now, s(11), 0, &files).unwrap().is_empty());
        assert_eq!(plan(&c, now, s(10), 0, &files).unwrap(), ["a", "b"]);
        assert_eq!(plan(&c, now, s(1), 0, &files).unwrap(), ["a", "b", "c"]);
        c.policy = RetentionPolicy::Hybrid;
        assert_eq!(plan(&c, now, None, 0, &files).unwrap(), ["a", "b", "c"]);
        assert!(plan(&c, now, s(1), 30, &files).is_err());
    }
}
