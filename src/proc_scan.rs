use crate::rules::ipv4_to_slash24;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedProcess {
    pub name: String,
    pub cidrs: Vec<String>,
}

/// Scans currently running Windows processes that have active external IPv4 TCP connections,
/// grouping their remote endpoints into deduplicated `/24` CIDRs.
pub fn scan_running_processes() -> Result<Vec<DetectedProcess>, String> {
    let task_out = run_hidden("tasklist", &["/FO", "CSV", "/NH"])?;
    let net_out = run_hidden("netstat", &["-ano", "-p", "TCP"])?;
    let pid_names = parse_tasklist_csv(&task_out);
    Ok(parse_netstat_tcp(&net_out, &pid_names))
}

fn run_hidden(program: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("{program} 실행 실패: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program} 실행 중 오류가 발생했습니다."));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn parse_tasklist_csv(csv: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let inner = trimmed.trim_start_matches('"').trim_end_matches('"');
        let mut fields = inner.split("\",\"");
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(pid_str) = fields.next() else {
            continue;
        };
        if let Ok(pid) = pid_str.trim().parse::<u32>() {
            if !name.trim().is_empty() {
                map.insert(pid, name.trim().to_string());
            }
        }
    }
    map
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    let [a, b, _, _] = ip.octets();
    // Exclude CGNAT 100.64.0.0/10
    !(a == 100 && (b & 0b1100_0000) == 64)
}

fn is_game_hint(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const HINTS: &[&str] = &[
        "dnf",
        "nexon",
        "neople",
        "riot",
        "league",
        "valorant",
        "steam",
        "battle",
        "overwatch",
        "maple",
        "lostark",
        "stove",
        "epic",
        "ncsoft",
        "purple",
        "pubg",
        "game",
    ];
    HINTS.iter().any(|h| lower.contains(h))
}

pub fn parse_netstat_tcp(netstat: &str, pid_names: &HashMap<u32, String>) -> Vec<DetectedProcess> {
    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for line in netstat.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 5 || !tokens[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        let Ok(remote) = tokens[2].parse::<SocketAddrV4>() else {
            continue;
        };
        let ip = *remote.ip();
        if !is_public_ipv4(ip) {
            continue;
        }
        let Ok(pid) = tokens[tokens.len() - 1].parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let Some(name) = pid_names.get(&pid) else {
            continue;
        };
        grouped
            .entry(name.clone())
            .or_default()
            .insert(ipv4_to_slash24(ip));
    }

    let mut result: Vec<DetectedProcess> = grouped
        .into_iter()
        .filter(|(_, cidrs)| !cidrs.is_empty())
        .map(|(name, cidrs)| DetectedProcess {
            name,
            cidrs: cidrs.into_iter().collect(),
        })
        .collect();

    result.sort_by(|a, b| {
        let a_game = is_game_hint(&a.name);
        let b_game = is_game_hint(&b.name);
        b_game
            .cmp(&a_game)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tasklist_csv_with_commas_in_memory() {
        let csv = "\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"
\"DNFM.exe\",\"42908\",\"Console\",\"1\",\"1,234,567 K\"
\"NexonLauncher64.exe\",\"5888\",\"Console\",\"1\",\"95,120 K\"
";
        let map = parse_tasklist_csv(csv);
        assert_eq!(map.get(&42908).map(String::as_str), Some("DNFM.exe"));
        assert_eq!(
            map.get(&5888).map(String::as_str),
            Some("NexonLauncher64.exe")
        );
    }

    #[test]
    fn parses_netstat_filters_private_and_groups_slash24() {
        let mut pids = HashMap::new();
        pids.insert(42908, "DNFM.exe".to_string());
        pids.insert(1000, "chrome.exe".to_string());

        let netstat = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:29861          0.0.0.0:0              LISTENING       42908
  TCP    192.168.50.3:29861     43.202.78.169:443      ESTABLISHED     42908
  TCP    192.168.50.3:29859     43.202.78.200:443      ESTABLISHED     42908
  TCP    192.168.50.3:29858     183.110.0.160:80       ESTABLISHED     42908
  TCP    192.168.50.3:29833     182.162.15.32:443      CLOSE_WAIT      42908
  TCP    192.168.50.3:29829     3.34.73.107:443        ESTABLISHED     42908
  TCP    192.168.50.3:50000     192.168.50.1:80        ESTABLISHED     1000
  TCP    127.0.0.1:50001        127.0.0.1:50002        ESTABLISHED     1000
  TCP    [::]:443               [::]:0                 LISTENING       1000
";

        let procs = parse_netstat_tcp(netstat, &pids);
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].name, "DNFM.exe");
        assert_eq!(
            procs[0].cidrs,
            vec![
                "182.162.15.0/24",
                "183.110.0.0/24",
                "3.34.73.0/24",
                "43.202.78.0/24",
            ]
        );
    }
}
