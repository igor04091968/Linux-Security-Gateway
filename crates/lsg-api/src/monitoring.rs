use std::{
    fs::File,
    io::{self, Read},
    time::{SystemTime, UNIX_EPOCH},
};

use lsg_core::{
    CollectorHealth, CollectorState, MonitoringSnapshot, MonitoringState, SystemResources,
};

const PROC_FILE_LIMIT: u64 = 64 * 1024;

pub(crate) fn collect() -> MonitoringSnapshot {
    collect_with_source("local_procfs", false)
}

pub(crate) fn demo() -> MonitoringSnapshot {
    collect_with_source("demo_synthetic", true)
}

fn collect_with_source(source: &str, synthetic: bool) -> MonitoringSnapshot {
    let (cpu, meminfo, load, uptime) = if synthetic {
        (None, None, None, None)
    } else {
        (
            read_proc("/proc/stat")
                .ok()
                .and_then(|text| parse_cpu(&text)),
            read_proc("/proc/meminfo")
                .ok()
                .and_then(|text| parse_meminfo(&text)),
            read_proc("/proc/loadavg")
                .ok()
                .and_then(|text| parse_loadavg(&text)),
            read_proc("/proc/uptime")
                .ok()
                .and_then(|text| parse_uptime(&text)),
        )
    };

    let resources = if synthetic {
        SystemResources {
            cpu_total_ticks: Some(32_000_000),
            cpu_idle_ticks: Some(20_000_000),
            memory_total_bytes: Some(8 * 1024 * 1024 * 1024),
            memory_available_bytes: Some(5 * 1024 * 1024 * 1024),
            load_average_milli: Some([250, 190, 120]),
            uptime_milliseconds: Some(3_600_000),
        }
    } else {
        SystemResources {
            cpu_total_ticks: cpu.map(|value| value.0),
            cpu_idle_ticks: cpu.map(|value| value.1),
            memory_total_bytes: meminfo.map(|value| value.0),
            memory_available_bytes: meminfo.map(|value| value.1),
            load_average_milli: load,
            uptime_milliseconds: uptime,
        }
    };
    let resource_values = [
        resources.cpu_total_ticks.is_some(),
        resources.cpu_idle_ticks.is_some(),
        resources.memory_total_bytes.is_some(),
        resources.memory_available_bytes.is_some(),
        resources.load_average_milli.is_some(),
        resources.uptime_milliseconds.is_some(),
    ];
    let available = resource_values.iter().filter(|value| **value).count();
    let state = if available == resource_values.len() {
        MonitoringState::Complete
    } else if available == 0 {
        MonitoringState::Failed
    } else {
        MonitoringState::Partial
    };
    let mut warnings = Vec::new();
    if available != resource_values.len() {
        warnings.push("system_resource_source_partial".to_owned());
    }
    warnings.push("network_monitoring_collectors_not_implemented".to_owned());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    MonitoringSnapshot {
        captured_at_unix_ms: now.as_millis().try_into().unwrap_or(u64::MAX),
        source: source.to_owned(),
        state: if state == MonitoringState::Complete {
            MonitoringState::Partial
        } else {
            state
        },
        resources,
        collectors: [
            ("api", CollectorState::Ready, "process_available"),
            (
                "interfaces",
                CollectorState::NotImplemented,
                "periodic_interface_collector_not_started",
            ),
            (
                "routing",
                CollectorState::NotImplemented,
                "route_change_monitor_not_started",
            ),
            (
                "firewall",
                CollectorState::NotImplemented,
                "firewall_counter_monitor_not_started",
            ),
            (
                "conntrack",
                CollectorState::NotImplemented,
                "conntrack_statistics_monitor_not_started",
            ),
        ]
        .into_iter()
        .map(|(collector, state, detail_code)| CollectorHealth {
            collector: collector.to_owned(),
            state,
            detail_code: detail_code.to_owned(),
        })
        .collect(),
        warnings,
    }
}

fn read_proc(path: &str) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(PROC_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > PROC_FILE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proc file exceeds the read limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid proc data"))
}

fn parse_cpu(input: &str) -> Option<(u64, u64)> {
    let mut fields = input
        .lines()
        .find(|line| line.starts_with("cpu "))?
        .split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let counters: Vec<u64> = fields.map(str::parse).collect::<Result<_, _>>().ok()?;
    if counters.len() < 4 {
        return None;
    }
    // Linux reports guest and guest_nice separately even though they are
    // already included in user and nice; summing them again double-counts.
    let total = counters
        .iter()
        .take(8)
        .try_fold(0_u64, |sum, value| sum.checked_add(*value))?;
    let idle = counters[3].checked_add(counters.get(4).copied().unwrap_or(0))?;
    if idle > total {
        return None;
    }
    Some((total, idle))
}

fn parse_meminfo(input: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in input.lines() {
        let (key, value) = line.split_once(':')?;
        if key != "MemTotal" && key != "MemAvailable" {
            continue;
        }
        let mut fields = value.split_whitespace();
        let amount = fields.next()?.parse::<u64>().ok()?;
        match key {
            "MemTotal" | "MemAvailable" => {
                if fields.next()? != "kB" || fields.next().is_some() {
                    return None;
                }
                let bytes = amount.checked_mul(1024)?;
                if key == "MemTotal" {
                    total = Some(bytes);
                } else {
                    available = Some(bytes);
                }
            }
            _ => {}
        }
    }
    let total = total?;
    let available = available?;
    (available <= total).then_some((total, available))
}

fn parse_loadavg(input: &str) -> Option<[u64; 3]> {
    let mut values = input.split_whitespace();
    let parse = |value: &str| -> Option<u64> {
        let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
        if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let whole = whole.parse::<u64>().ok()?;
        let fraction = if fraction.is_empty() {
            0
        } else {
            fraction.parse::<u64>().ok()? * 10_u64.checked_pow(3 - fraction.len() as u32)?
        };
        whole.checked_mul(1000)?.checked_add(fraction)
    };
    Some([
        parse(values.next()?)?,
        parse(values.next()?)?,
        parse(values.next()?)?,
    ])
}

fn parse_uptime(input: &str) -> Option<u64> {
    let value = input.split_whitespace().next()?;
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?;
    let millis = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().ok()? * 10_u64.checked_pow(3 - fraction.len() as u32)?
    };
    whole.checked_mul(1000)?.checked_add(millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_parsers_keep_counters_wide_and_convert_units() {
        assert_eq!(
            parse_cpu("cpu 4294967296 0 5 10 2 3 4 5 900 800\ncpu0 1 2 3 4"),
            Some((4294967325, 12))
        );
        assert_eq!(
            parse_meminfo("MemTotal: 16384 kB\nMemFree: 128 kB\nMemAvailable: 8192 kB\n"),
            Some((16_777_216, 8_388_608))
        );
        assert_eq!(
            parse_loadavg("1.25 0.5 3.125 1/2 44"),
            Some([1250, 500, 3125])
        );
        assert_eq!(parse_uptime("123.456 78.9"), Some(123_456));
    }

    #[test]
    fn malformed_or_overflowing_values_are_not_replaced_with_zero() {
        assert_eq!(parse_cpu("cpu 1 2 3"), None);
        assert_eq!(
            parse_meminfo("MemTotal: 18446744073709551615 kB\nMemAvailable: 1 kB"),
            None
        );
        assert_eq!(parse_loadavg("NaN 0 0"), None);
        assert_eq!(parse_uptime("1.1234"), None);
    }

    #[test]
    fn demo_is_explicitly_synthetic_and_does_not_read_procfs() {
        let snapshot = demo();
        assert_eq!(snapshot.source, "demo_synthetic");
        assert_eq!(snapshot.state, MonitoringState::Partial);
        assert_eq!(
            snapshot.resources.memory_total_bytes,
            Some(8 * 1024 * 1024 * 1024)
        );
        assert!(
            snapshot
                .warnings
                .contains(&"network_monitoring_collectors_not_implemented".to_owned())
        );
    }

    #[test]
    fn local_report_explicitly_marks_unimplemented_network_collectors() {
        let snapshot = collect();
        assert_eq!(snapshot.source, "local_procfs");
        assert_eq!(snapshot.state, MonitoringState::Partial);
        assert!(
            snapshot
                .collectors
                .iter()
                .filter(|collector| collector.collector != "api")
                .all(|collector| collector.state == CollectorState::NotImplemented)
        );
    }
}
