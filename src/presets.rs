use crate::rules::{ipv4_to_slash24, normalize_endpoint, RoutingRule, WanUnit};
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};

#[derive(Debug, Clone, Copy)]
pub struct RoutingPreset {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub domains: &'static [&'static str],
}

pub const PRESETS: &[RoutingPreset] = &[
    RoutingPreset {
        title: "🎮 던파 모바일 (DNFM · 넥슨)",
        subtitle: "던파 모바일 인증(20014 오류) · 넥슨 로그인 대역",
        domains: &[
            "183.110.0.0/24",
            "182.162.15.0/24",
            "162.159.140.0/24",
            "172.66.0.0/24",
            "52.84.150.0/24",
            "43.200.0.0/14",
            "3.34.0.0/15",
            "52.78.0.0/15",
            "99.83.221.0/24",
            "75.2.65.0/24",
        ],
    },
    RoutingPreset {
        title: "🏦 주요 은행 한 번에 고정",
        subtitle: "국민 · 신한 · 우리 · 하나 · 농협 · 카카오뱅크 · 토스뱅크",
        domains: &[
            "www.kbstar.com",
            "www.shinhan.com",
            "www.wooribank.com",
            "www.kebhana.com",
            "banking.nonghyup.com",
            "www.kakaobank.com",
            "www.tossbank.com",
        ],
    },
    RoutingPreset {
        title: "🏛️ 정부·공공 · 결제 고정",
        subtitle: "정부24 · 홈택스 · 토스페이먼츠 · KG이니시스",
        domains: &[
            "www.gov.kr",
            "hometax.go.kr",
            "api.tosspayments.com",
            "stdpay.inicis.com",
        ],
    },
    RoutingPreset {
        title: "🎮 라이엇 게임즈 고정",
        subtitle: "리그 오브 레전드(롤) · 발로란트",
        domains: &[
            "auth.riotgames.com",
            "kr.api.riotgames.com",
            "leagueoflegends.com",
            "playvalorant.com",
        ],
    },
    RoutingPreset {
        title: "🎮 넥슨 · 블리자드 · 스팀 로그인",
        subtitle: "메이플·서든·오버워치·스팀 인증 서버",
        domains: &[
            "www.nexon.com",
            "nxlogin.nexon.com",
            "kr.battle.net",
            "login.steampowered.com",
        ],
    },
];

/// Strips optional `http://` / `https://`, path, and port from a user-entered domain or URL.
pub fn extract_host_or_ip(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    }
    if let Some((host_port, _path)) = s.split_once('/') {
        // Keep CIDR if the suffix looks like a prefix length (`0..=32`) and host_port is an IPv4.
        if normalize_endpoint(s).is_ok() {
            return s.to_string();
        }
        s = host_port;
    }
    if let Some((host, _port)) = s.split_once(':') {
        s = host;
    }
    s.trim().to_string()
}

/// Resolves a list of domains, URLs, IPv4 addresses, or CIDRs into deduplicated target specs.
/// Domains and single IPv4s are grouped into `/24` CIDRs so CDN IP rotation stays covered
/// without wasting ASUSWRT's 32-rule limit.
pub fn resolve_targets_to_rules(
    targets: &[&str],
    src_ip: &str,
    wan: WanUnit,
) -> Result<Vec<RoutingRule>, String> {
    let mut cidrs = BTreeSet::new();
    let mut unresolved = Vec::new();

    for raw in targets {
        let cleaned = extract_host_or_ip(raw);
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.contains('/') {
            if let Ok(norm) = normalize_endpoint(&cleaned) {
                cidrs.insert(norm);
                continue;
            }
        }
        if let Ok(ip) = cleaned.parse::<std::net::Ipv4Addr>() {
            cidrs.insert(ipv4_to_slash24(ip));
            continue;
        }
        match (cleaned.as_str(), 443).to_socket_addrs() {
            Ok(addrs) => {
                let mut found_v4 = false;
                for addr in addrs {
                    if let IpAddr::V4(v4) = addr.ip() {
                        cidrs.insert(ipv4_to_slash24(v4));
                        found_v4 = true;
                    }
                }
                if !found_v4 {
                    unresolved.push(cleaned);
                }
            }
            Err(_) => unresolved.push(cleaned),
        }
    }

    if cidrs.is_empty() {
        return Err(format!(
            "입력한 주소에서 IPv4를 찾지 못했습니다: {}",
            unresolved.join(", ")
        ));
    }

    let mut rules = Vec::with_capacity(cidrs.len());
    for dst in cidrs {
        rules.push(RoutingRule::new(src_ip, &dst, wan)?);
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hosts_from_urls_and_preserves_cidr() {
        assert_eq!(extract_host_or_ip("https://www.kbstar.com/index.jsp"), "www.kbstar.com");
        assert_eq!(extract_host_or_ip("http://example.com:8080/a"), "example.com");
        assert_eq!(extract_host_or_ip("183.110.0.0/24"), "183.110.0.0/24");
    }

    #[test]
    fn resolves_direct_ip_and_cidr_without_network() {
        let rules = resolve_targets_to_rules(
            &["52.78.153.209", "183.110.0.0/24", "52.78.153.10"],
            "192.168.50.3",
            WanUnit::Primary,
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].dst, "183.110.0.0/24");
        assert_eq!(rules[1].dst, "52.78.153.0/24");
    }

    #[test]
    fn errors_when_nothing_resolves() {
        let res = resolve_targets_to_rules(
            &["nonexistent.invalid.localdomain.test"],
            "192.168.50.3",
            WanUnit::Primary,
        );
        assert!(res.is_err());
    }
}
