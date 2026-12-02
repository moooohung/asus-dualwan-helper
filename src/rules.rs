use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

pub const MAX_RULES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WanUnit {
    Primary,
    Secondary,
}

impl WanUnit {
    pub fn as_nvram_str(self) -> &'static str {
        match self {
            WanUnit::Primary => "0",
            WanUnit::Secondary => "1",
        }
    }

    pub fn label_ko(self) -> &'static str {
        match self {
            WanUnit::Primary => "1번 회선 (기본 WAN)",
            WanUnit::Secondary => "2번 회선 (보조 WAN)",
        }
    }

    pub fn from_nvram_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "0" => Ok(WanUnit::Primary),
            "1" => Ok(WanUnit::Secondary),
            other => Err(format!("지원하지 않는 WAN 번호입니다: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutingRule {
    pub src: String,
    pub dst: String,
    pub wan: WanUnit,
}

impl RoutingRule {
    pub fn new(src: &str, dst: &str, wan: WanUnit) -> Result<Self, String> {
        let src_norm = normalize_endpoint(src)?;
        let dst_norm = normalize_endpoint(dst)?;
        Ok(Self {
            src: src_norm,
            dst: dst_norm,
            wan,
        })
    }
}

impl fmt::Display for RoutingRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {} ({})", self.src, self.dst, self.wan.label_ko())
    }
}

/// Validates and normalizes an endpoint (`"all"`, IPv4 address, or IPv4 CIDR `/0`..=`/32`).
/// Rejects any shell metacharacters, whitespace, or invalid syntax.
pub fn normalize_endpoint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("주소 값이 비어 있습니다.".to_string());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok("all".to_string());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_part)
            .map_err(|_| format!("올바른 IPv4 CIDR 형식이 아닙니다: {trimmed}"))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("올바른 서브넷 마스크(/0~/32)가 아닙니다: {trimmed}"))?;
        if prefix > 32 {
            return Err(format!("서브넷 마스크는 0~32 사이여야 합니다: {trimmed}"));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip = Ipv4Addr::from_str(trimmed)
            .map_err(|_| format!("올바른 IPv4 또는 'all'이 아닙니다: {trimmed}"))?;
        Ok(ip.to_string())
    }
}

/// Converts an IPv4 address into its `/24` network CIDR (e.g. `1.2.3.4` -> `1.2.3.0/24`).
pub fn ipv4_to_slash24(ip: Ipv4Addr) -> String {
    let [a, b, c, _] = ip.octets();
    format!("{a}.{b}.{c}.0/24")
}

/// Parses ASUSWRT `wans_routing_rulelist` NVRAM string (e.g. `<192.168.50.3>all>0<...`).
/// Also handles HTML-encoded `&#60;` / `&gt;` and optional trailing `>` gracefully.
pub fn parse_rulelist(raw: &str) -> Result<Vec<RoutingRule>, String> {
    let normalized = raw
        .trim()
        .replace("&#60;", "<")
        .replace("&lt;", "<")
        .replace("&gt;", ">");

    if normalized.is_empty() {
        return Ok(Vec::new());
    }

    let mut rules = Vec::new();
    for entry in normalized.split('<') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let parts: Vec<&str> = entry.split('>').filter(|p| !p.is_empty()).collect();
        if parts.len() != 3 {
            return Err(format!("라우팅 규칙 형식이 올바르지 않습니다: {entry}"));
        }
        let wan = WanUnit::from_nvram_str(parts[2])?;
        let rule = RoutingRule::new(parts[0], parts[1], wan)?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Serializes routing rules into ASUSWRT `wans_routing_rulelist` format (`<src>dst>wan_unit`).
pub fn serialize_rulelist(rules: &[RoutingRule]) -> Result<String, String> {
    if rules.len() > MAX_RULES {
        return Err(format!(
            "라우팅 규칙은 최대 {MAX_RULES}개까지 저장할 수 있습니다 (현재 {}개).",
            rules.len()
        ));
    }
    let mut out = String::new();
    for rule in rules {
        let src = normalize_endpoint(&rule.src)?;
        let dst = normalize_endpoint(&rule.dst)?;
        out.push('<');
        out.push_str(&src);
        out.push('>');
        out.push_str(&dst);
        out.push('>');
        out.push_str(rule.wan.as_nvram_str());
    }
    Ok(out)
}

/// Returns true if the given PC IP is pinned to Primary WAN for all destinations (`pc_ip -> all -> Primary`).
pub fn is_pc_safe_mode(rules: &[RoutingRule], pc_ip: &str) -> bool {
    let Ok(norm_ip) = normalize_endpoint(pc_ip) else {
        return false;
    };
    rules
        .iter()
        .any(|r| r.src == norm_ip && r.dst == "all" && r.wan == WanUnit::Primary)
}

/// Idempotently enables Safe Mode (`pc_ip -> all -> Primary`) while preserving all other rules.
pub fn enable_pc_safe_mode(
    rules: &[RoutingRule],
    pc_ip: &str,
) -> Result<Vec<RoutingRule>, String> {
    let norm_ip = normalize_endpoint(pc_ip)?;
    if norm_ip == "all" || norm_ip.contains('/') {
        return Err("내 PC IP는 단일 IPv4 주소여야 합니다 (예: 192.168.50.3).".to_string());
    }
    let target = RoutingRule::new(&norm_ip, "all", WanUnit::Primary)?;
    if rules.contains(&target) {
        return Ok(rules.to_vec());
    }
    if rules.len() >= MAX_RULES {
        return Err(format!(
            "규칙이 이미 최대 {MAX_RULES}개 찼습니다. 불필요한 규칙을 1개 지운 뒤 다시 시도하세요."
        ));
    }
    let mut updated = Vec::with_capacity(rules.len() + 1);
    updated.push(target);
    updated.extend(rules.iter().cloned());
    Ok(updated)
}

/// Disables Safe Mode (`pc_ip -> all -> Primary`) while preserving all other rules.
pub fn disable_pc_safe_mode(rules: &[RoutingRule], pc_ip: &str) -> Vec<RoutingRule> {
    let Ok(norm_ip) = normalize_endpoint(pc_ip) else {
        return rules.to_vec();
    };
    rules
        .iter()
        .filter(|r| !(r.src == norm_ip && r.dst == "all" && r.wan == WanUnit::Primary))
        .cloned()
        .collect()
}

/// Appends new rules without duplicating existing ones, respecting `max_rules`.
/// Returns `(updated_rules, added_count)`.
pub fn add_rules_dedup(
    existing: &[RoutingRule],
    additions: &[RoutingRule],
    max_rules: usize,
) -> Result<(Vec<RoutingRule>, usize), String> {
    let mut updated = existing.to_vec();
    let mut added = 0usize;
    for rule in additions {
        if updated.contains(rule) {
            continue;
        }
        if updated.len() >= max_rules {
            return Err(format!(
                "최대 규칙 수({max_rules}개)를 초과했습니다. 기존 규칙 중 일부를 삭제한 뒤 다시 추가하세요."
            ));
        }
        updated.push(rule.clone());
        added += 1;
    }
    Ok((updated, added))
}

fn parse_cidr_u32(endpoint: &str) -> Option<(u32, u8)> {
    if endpoint == "all" {
        return None;
    }
    if let Some((ip_part, prefix_part)) = endpoint.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_part).ok()?;
        let prefix: u8 = prefix_part.parse().ok()?;
        if prefix <= 32 {
            Some((u32::from(ip), prefix))
        } else {
            None
        }
    } else {
        let ip = Ipv4Addr::from_str(endpoint).ok()?;
        Some((u32::from(ip), 32))
    }
}

/// Returns `true` if `broad` covers every IPv4 address represented by `narrow`.
pub fn endpoint_covers(broad: &str, narrow: &str) -> bool {
    if broad == "all" {
        return true;
    }
    if narrow == "all" {
        return false;
    }
    let (Some((b_ip, b_prefix)), Some((n_ip, n_prefix))) =
        (parse_cidr_u32(broad), parse_cidr_u32(narrow))
    else {
        return false;
    };
    if b_prefix > n_prefix {
        return false;
    }
    let mask = if b_prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - b_prefix)
    };
    (b_ip & mask) == (n_ip & mask)
}

/// Returns `true` if `broad` makes `narrow` redundant on the same WAN unit.
pub fn rule_covers(broad: &RoutingRule, narrow: &RoutingRule) -> bool {
    broad.wan == narrow.wan
        && endpoint_covers(&broad.src, &narrow.src)
        && endpoint_covers(&broad.dst, &narrow.dst)
}

/// Removes exact duplicate rules and narrower rules already covered by a broader rule
/// (e.g., `192.168.50.3 -> 43.202.78.0/24` covered by `all -> 43.200.0.0/14`).
/// Returns `(kept, removed)`.
pub fn prune_covered_rules(rules: &[RoutingRule]) -> (Vec<RoutingRule>, Vec<RoutingRule>) {
    let mut deduped: Vec<RoutingRule> = Vec::with_capacity(rules.len());
    let mut removed: Vec<RoutingRule> = Vec::new();

    for rule in rules {
        if deduped.contains(rule) {
            removed.push(rule.clone());
        } else {
            deduped.push(rule.clone());
        }
    }

    let mut kept = Vec::with_capacity(deduped.len());
    for (idx, rule) in deduped.iter().enumerate() {
        let covered_by_other = deduped
            .iter()
            .enumerate()
            .any(|(j, other)| j != idx && rule_covers(other, rule));
        if covered_by_other {
            removed.push(rule.clone());
        } else {
            kept.push(rule.clone());
        }
    }

    (kept, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_parse_and_serialize() {
        let raw = "<192.168.50.3>52.78.153.209>0<192.168.50.3>183.110.0.0/24>0<all>1.1.1.1>1";
        let parsed = parse_rulelist(raw).expect("should parse valid rulelist");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].src, "192.168.50.3");
        assert_eq!(parsed[0].dst, "52.78.153.209");
        assert_eq!(parsed[0].wan, WanUnit::Primary);
        assert_eq!(parsed[1].dst, "183.110.0.0/24");
        assert_eq!(parsed[2].src, "all");
        assert_eq!(parsed[2].wan, WanUnit::Secondary);

        let serialized = serialize_rulelist(&parsed).expect("should serialize");
        assert_eq!(serialized, raw);
    }

    #[test]
    fn parse_handles_html_entities_and_empty() {
        assert!(parse_rulelist("").unwrap().is_empty());
        let html = "&#60;192.168.50.3&gt;all&gt;0";
        let parsed = parse_rulelist(html).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(is_pc_safe_mode(&parsed, "192.168.50.3"));
    }

    #[test]
    fn rejects_shell_metacharacters_and_bad_cidr() {
        assert!(normalize_endpoint("192.168.50.3; rm -rf /").is_err());
        assert!(normalize_endpoint("1.1.1.1' && reboot").is_err());
        assert!(normalize_endpoint("$(whoami)").is_err());
        assert!(normalize_endpoint("10.0.0.1/33").is_err());
        assert!(normalize_endpoint("not-an-ip").is_err());
        assert_eq!(normalize_endpoint("  ALL ").unwrap(), "all");
        assert_eq!(
            normalize_endpoint(" 192.168.50.0/24 ").unwrap(),
            "192.168.50.0/24"
        );
    }

    #[test]
    fn pc_safe_mode_toggle_is_idempotent_and_preserves_other_rules() {
        let initial = parse_rulelist("<192.168.50.3>52.78.153.209>0").unwrap();
        assert!(!is_pc_safe_mode(&initial, "192.168.50.3"));

        let enabled_once = enable_pc_safe_mode(&initial, "192.168.50.3").unwrap();
        assert_eq!(enabled_once.len(), 2);
        assert!(is_pc_safe_mode(&enabled_once, "192.168.50.3"));

        let enabled_twice = enable_pc_safe_mode(&enabled_once, "192.168.50.3").unwrap();
        assert_eq!(enabled_twice, enabled_once);

        let disabled = disable_pc_safe_mode(&enabled_twice, "192.168.50.3");
        assert_eq!(disabled, initial);
        assert!(!is_pc_safe_mode(&disabled, "192.168.50.3"));
    }

    #[test]
    fn enforces_max_rules_and_dedup() {
        let mut base = Vec::new();
        for i in 1..=31 {
            base.push(RoutingRule::new("192.168.50.3", &format!("10.0.0.{i}"), WanUnit::Primary).unwrap());
        }
        let dup = vec![
            RoutingRule::new("192.168.50.3", "10.0.0.1", WanUnit::Primary).unwrap(),
            RoutingRule::new("192.168.50.3", "10.0.0.99", WanUnit::Primary).unwrap(),
        ];
        let (merged, added) = add_rules_dedup(&base, &dup, MAX_RULES).unwrap();
        assert_eq!(added, 1);
        assert_eq!(merged.len(), 32);

        let overflow = vec![RoutingRule::new("192.168.50.3", "10.0.0.100", WanUnit::Primary).unwrap()];
        assert!(add_rules_dedup(&merged, &overflow, MAX_RULES).is_err());
    }

    #[test]
    fn converts_ipv4_to_slash24() {
        assert_eq!(ipv4_to_slash24(Ipv4Addr::new(52, 78, 153, 209)), "52.78.153.0/24");
    }

    #[test]
    fn prunes_narrow_and_duplicate_rules_covered_by_broader_rules() {
        let raw = concat!(
            "<10.6.0.0/24>all>0",
            "<192.168.50.3>183.110.0.0/24>0",
            "<192.168.50.3>183.110.0.7>0",
            "<192.168.50.3>43.202.78.0/24>0",
            "<192.168.50.3>13.124.0.0/15>0",
            "<192.168.50.3>1.1.1.1>1",
            "<all>183.110.0.0/24>0",
            "<all>43.200.0.0/14>0",
            "<all>1.1.1.1>0",
            "<all>183.110.0.0/24>0"
        );
        let rules = parse_rulelist(raw).unwrap();
        let (kept, removed) = prune_covered_rules(&rules);

        assert_eq!(removed.len(), 4);
        assert_eq!(kept.len(), 6);
        assert!(kept.contains(&RoutingRule::new("10.6.0.0/24", "all", WanUnit::Primary).unwrap()));
        assert!(kept.contains(&RoutingRule::new("192.168.50.3", "13.124.0.0/15", WanUnit::Primary).unwrap()));
        assert!(kept.contains(&RoutingRule::new("192.168.50.3", "1.1.1.1", WanUnit::Secondary).unwrap()));
        assert!(kept.contains(&RoutingRule::new("all", "183.110.0.0/24", WanUnit::Primary).unwrap()));
        assert!(kept.contains(&RoutingRule::new("all", "43.200.0.0/14", WanUnit::Primary).unwrap()));
        assert!(!kept.contains(&RoutingRule::new("192.168.50.3", "43.202.78.0/24", WanUnit::Primary).unwrap()));
    }
}
