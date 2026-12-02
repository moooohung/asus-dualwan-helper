use crate::rules::{normalize_endpoint, parse_rulelist, serialize_rulelist, RoutingRule};
use std::path::Path;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const ASKPASS_ENV: &str = "ASUS_DW_ASKPASS_SECRET";
pub const ASKPASS_MODE_ENV: &str = "ASUS_DW_ASKPASS_MODE";

#[derive(Debug, Clone)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterStatus {
    pub dualwan: String,
    pub mode: String,
    pub lb_ratio: String,
    pub routing_enable: bool,
    pub rules: Vec<RoutingRule>,
    pub wan0_ip: String,
    pub wan1_ip: String,
    pub wan0_connected: bool,
    pub wan1_connected: bool,
    pub hwnat_enabled: Option<bool>,
    pub table100_ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstantPcAction {
    Enable(bool),
}

fn find_ssh_executable() -> &'static str {
    let sys_ssh = r"C:\Windows\System32\OpenSSH\ssh.exe";
    if Path::new(sys_ssh).exists() {
        sys_ssh
    } else {
        "ssh"
    }
}

pub fn validate_ssh_target(target: &SshTarget) -> Result<(), String> {
    let host = target.host.trim();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return Err("공유기 IP 주소 형식이 올바르지 않습니다.".to_string());
    }
    let user = target.username.trim();
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("공유기 관리자 아이디 형식이 올바르지 않습니다.".to_string());
    }
    if target.password.is_empty() {
        return Err("공유기 관리자 비밀번호를 입력해 주세요.".to_string());
    }
    Ok(())
}

pub fn run_ssh_command(target: &SshTarget, remote_cmd: &str) -> Result<String, String> {
    validate_ssh_target(target)?;
    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로 확인 실패: {e}"))?;

    let mut cmd = Command::new(find_ssh_executable());
    cmd.args([
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=7",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
        "-p",
        &target.port.to_string(),
        &format!("{}@{}", target.username.trim(), target.host.trim()),
        remote_cmd,
    ]);
    cmd.env("SSH_ASKPASS", &exe);
    cmd.env("SSH_ASKPASS_REQUIRE", "force");
    cmd.env("DISPLAY", "asus-dualwan-helper:0");
    cmd.env(ASKPASS_MODE_ENV, "1");
    cmd.env(ASKPASS_ENV, &target.password);

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Windows SSH 실행 실패: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        return Err(map_ssh_error(&stderr, target));
    }
    Ok(stdout)
}

fn map_ssh_error(stderr: &str, target: &SshTarget) -> String {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("authentication failed") {
        return "공유기 아이디 또는 비밀번호가 맞지 않습니다. 다시 확인해 주세요.".to_string();
    }
    if lower.contains("connection refused") {
        return format!(
            "공유기 SSH({}:{}) 연결이 거부되었습니다. 공유기 관리 -> 시스템에서 SSH(LAN 전용)와 포트를 확인해 주세요.",
            target.host, target.port
        );
    }
    if lower.contains("timed out") || lower.contains("no route to host") {
        return format!(
            "공유기({}:{})에 연결할 수 없습니다. PC가 공유기 네트워크에 연결되어 있는지 확인해 주세요.",
            target.host, target.port
        );
    }
    let clean = stderr.trim();
    if clean.is_empty() {
        "공유기 SSH 명령 실행 중 알 수 없는 오류가 발생했습니다.".to_string()
    } else {
        format!("공유기 연결 오류: {clean}")
    }
}

pub fn fetch_router_status(target: &SshTarget) -> Result<RouterStatus, String> {
    let script = concat!(
        "echo wans_dualwan=$(nvram get wans_dualwan);",
        "echo wans_mode=$(nvram get wans_mode);",
        "echo wans_lb_ratio=$(nvram get wans_lb_ratio);",
        "echo wans_routing_enable=$(nvram get wans_routing_enable);",
        "echo wans_routing_rulelist=$(nvram get wans_routing_rulelist);",
        "echo wan0_ipaddr=$(nvram get wan0_ipaddr);",
        "echo wan1_ipaddr=$(nvram get wan1_ipaddr);",
        "echo wan0_state_t=$(nvram get wan0_state_t);",
        "echo wan1_state_t=$(nvram get wan1_state_t);",
        "echo ctf_disable=$(nvram get ctf_disable);",
        "echo fc_disable=$(nvram get fc_disable);",
        "if ip route show table 100 2>/dev/null | grep -q '^default'; then echo table100_ready=1; else echo table100_ready=0; fi"
    );
    let output = run_ssh_command(target, script)?;
    parse_router_status(&output)
}

pub fn parse_router_status(output: &str) -> Result<RouterStatus, String> {
    let mut dualwan = String::new();
    let mut mode = String::new();
    let mut lb_ratio = String::new();
    let mut routing_enable = false;
    let mut rulelist_raw = String::new();
    let mut wan0_ip = String::new();
    let mut wan1_ip = String::new();
    let mut wan0_state = String::new();
    let mut wan1_state = String::new();
    let mut ctf_disable = String::new();
    let mut fc_disable = String::new();
    let mut table100_ready = false;

    for line in output.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "wans_dualwan" => dualwan = v.to_string(),
            "wans_mode" => mode = v.to_string(),
            "wans_lb_ratio" => lb_ratio = v.to_string(),
            "wans_routing_enable" => routing_enable = v == "1",
            "wans_routing_rulelist" => rulelist_raw = v.to_string(),
            "wan0_ipaddr" => wan0_ip = v.to_string(),
            "wan1_ipaddr" => wan1_ip = v.to_string(),
            "wan0_state_t" => wan0_state = v.to_string(),
            "wan1_state_t" => wan1_state = v.to_string(),
            "ctf_disable" => ctf_disable = v.to_string(),
            "fc_disable" => fc_disable = v.to_string(),
            "table100_ready" => table100_ready = v == "1",
            _ => {}
        }
    }

    let rules = parse_rulelist(&rulelist_raw)?;
    let hwnat_enabled = match (ctf_disable.as_str(), fc_disable.as_str()) {
        ("0", _) | (_, "0") => Some(true),
        ("1", _) | (_, "1") => Some(false),
        _ => None,
    };

    Ok(RouterStatus {
        dualwan,
        mode,
        lb_ratio,
        routing_enable,
        rules,
        wan0_ip,
        wan1_ip,
        wan0_connected: wan0_state == "2",
        wan1_connected: wan1_state == "2",
        hwnat_enabled,
        table100_ready,
    })
}

pub fn build_apply_command(
    rules: &[RoutingRule],
    pc_ip: Option<&str>,
    instant_action: Option<InstantPcAction>,
) -> Result<String, String> {
    let serialized = serialize_rulelist(rules)?;
    if serialized.contains('\'') || serialized.contains('\n') || serialized.contains('\r') {
        return Err("직렬화된 규칙에 허용되지 않는 문자가 포함되어 있습니다.".to_string());
    }

    let base_nvram = format!(
        "nvram set wans_routing_enable=1 && nvram set wans_routing_rulelist='{serialized}' && nvram commit"
    );

    if let (Some(raw_ip), Some(InstantPcAction::Enable(enable))) = (pc_ip, instant_action) {
        let norm_ip = normalize_endpoint(raw_ip)?;
        if norm_ip == "all" || norm_ip.contains('/') {
            return Err("즉시 전환용 PC IP는 단일 IPv4여야 합니다.".to_string());
        }
        let live_rule = if enable {
            format!(
                "PRIO=150; FWM=$(ip rule show 2>/dev/null | grep -i 'fwmark' | sed -n 's/^\\([0-9][0-9]*\\):.*/\\1/p' | sort -n | head -n 1); if [ -n \"$FWM\" ] && [ \"$FWM\" -le 150 ]; then PRIO=$((FWM > 10 ? FWM - 10 : 1)); fi; ip rule add from {norm_ip} table 100 prio $PRIO"
            )
        } else {
            "true".to_string()
        };
        Ok(format!(
            "{base_nvram} && if ip route show table 100 2>/dev/null | grep -q '^default'; then while ip rule del from {norm_ip} table 100 2>/dev/null; do :; done; {live_rule}; ip route flush cache; echo MODE=INSTANT; else service restart_wan; echo MODE=RESTART_WAN; fi"
        ))
    } else {
        Ok(format!(
            "{base_nvram} && service restart_wan && echo MODE=RESTART_WAN"
        ))
    }
}

pub fn apply_routing_rules(
    target: &SshTarget,
    rules: &[RoutingRule],
    pc_ip: Option<&str>,
    instant_action: Option<InstantPcAction>,
) -> Result<RouterStatus, String> {
    let cmd = build_apply_command(rules, pc_ip, instant_action)?;
    let _out = run_ssh_command(target, &cmd)?;
    fetch_router_status(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_router_status_output() {
        let sample = "\
wans_dualwan=wan lan
wans_mode=lb
wans_lb_ratio=1:1
wans_routing_enable=1
wans_routing_rulelist=<192.168.50.3>all>0<192.168.50.3>52.78.153.209>0
wan0_ipaddr=203.0.113.10
wan1_ipaddr=198.51.100.20
wan0_state_t=2
wan1_state_t=2
ctf_disable=0
fc_disable=
table100_ready=1
";
        let st = parse_router_status(sample).unwrap();
        assert_eq!(st.dualwan, "wan lan");
        assert_eq!(st.mode, "lb");
        assert_eq!(st.lb_ratio, "1:1");
        assert!(st.routing_enable);
        assert_eq!(st.rules.len(), 2);
        assert!(st.wan0_connected);
        assert!(st.wan1_connected);
        assert_eq!(st.hwnat_enabled, Some(true));
        assert!(st.table100_ready);
    }

    #[test]
    fn builds_safe_instant_and_restart_commands() {
        let rules = parse_rulelist("<192.168.50.3>all>0").unwrap();
        let instant_cmd = build_apply_command(
            &rules,
            Some("192.168.50.3"),
            Some(InstantPcAction::Enable(true)),
        )
        .unwrap();
        assert!(instant_cmd.contains("nvram set wans_routing_rulelist='<192.168.50.3>all>0'"));
        assert!(instant_cmd.contains("ip rule add from 192.168.50.3 table 100 prio $PRIO"));
        assert!(instant_cmd.contains("fwmark"));
        assert!(instant_cmd.contains("ip route flush cache"));
        assert!(instant_cmd.contains("service restart_wan"));

        let full_cmd = build_apply_command(&rules, None, None).unwrap();
        assert!(full_cmd.ends_with("service restart_wan && echo MODE=RESTART_WAN"));
    }

    #[test]
    fn rejects_invalid_ssh_target_inputs() {
        let bad_host = SshTarget {
            host: "192.168.50.1; calc".to_string(),
            port: 22,
            username: "admin".to_string(),
            password: "pw".to_string(),
        };
        assert!(validate_ssh_target(&bad_host).is_err());
    }
}
