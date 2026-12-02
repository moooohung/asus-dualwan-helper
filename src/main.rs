#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod presets;
mod proc_scan;
mod rules;
mod ssh;

use config::{config_file_path, detect_local_pc_ip, load_config, save_config, AppConfig};
use eframe::egui;
use presets::{resolve_targets_to_rules, PRESETS};
use proc_scan::{scan_running_processes, DetectedProcess};
use rules::{
    add_rules_dedup, disable_pc_safe_mode, enable_pc_safe_mode, is_pc_safe_mode,
    prune_covered_rules, RoutingRule, WanUnit, MAX_RULES,
};
use ssh::{apply_routing_rules, fetch_router_status, InstantPcAction, RouterStatus, SshTarget};
use std::fs;
use std::io::Write;
use std::sync::mpsc::{self, Receiver};
use std::thread;

fn is_askpass_invocation(args: &[String], has_mode_env: bool, has_secret_env: bool) -> bool {
    has_mode_env || has_secret_env || args.iter().any(|arg| arg == "--askpass")
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let has_mode_env = std::env::var_os(ssh::ASKPASS_MODE_ENV).is_some();
    let has_secret_env = std::env::var_os(ssh::ASKPASS_ENV).is_some();
    if is_askpass_invocation(&args, has_mode_env, has_secret_env) {
        let secret = std::env::var(ssh::ASKPASS_ENV).unwrap_or_default();
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{secret}");
        let _ = stdout.flush();
        return Ok(());
    }

    if args.iter().any(|arg| arg == "--prune-duplicates") {
        if let Err(err) = run_prune_duplicates_cli() {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{err}");
            let _ = stderr.flush();
            std::process::exit(1);
        }
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([660.0, 820.0])
            .with_min_inner_size([540.0, 640.0]),
        ..Default::default()
    };

    eframe::run_native(
        "ASUS 듀얼 WAN 도우미 (2기가 / 은행·게임 안전 모드)",
        options,
        Box::new(|cc| Ok(Box::new(DualWanApp::new(cc)))),
    )
}

fn run_prune_duplicates_cli() -> Result<(), String> {
    let (cfg, password) = load_config(&config_file_path());
    if password.is_empty() {
        return Err("저장된 공유기 비밀번호가 없습니다. GUI에서 먼저 연결해 주세요.".to_string());
    }
    let target = SshTarget {
        host: cfg.router_ip.trim().to_string(),
        port: cfg.ssh_port,
        username: cfg.username.trim().to_string(),
        password,
    };
    let before = fetch_router_status(&target)?;
    let (kept, removed) = prune_covered_rules(&before.rules);
    let mut stdout = std::io::stdout().lock();
    if removed.is_empty() {
        let _ = writeln!(stdout, "NO_DUPLICATES COUNT={}", before.rules.len());
        for rule in &before.rules {
            let _ = writeln!(stdout, "KEPT: {rule}");
        }
        let _ = stdout.flush();
        return Ok(());
    }
    let after = apply_routing_rules(&target, &kept, None, None)?;
    let _ = writeln!(
        stdout,
        "BEFORE={} AFTER={} REMOVED={}",
        before.rules.len(),
        after.rules.len(),
        removed.len()
    );
    for rule in &removed {
        let _ = writeln!(stdout, "REMOVED: {rule}");
    }
    for rule in &after.rules {
        let _ = writeln!(stdout, "KEPT: {rule}");
    }
    let _ = stdout.flush();
    Ok(())
}

enum BannerKind {
    Success,
    Error,
}

struct WorkerOutcome {
    result: Result<(RouterStatus, String), String>,
}

struct DualWanApp {
    cfg: AppConfig,
    password: String,
    status: Option<RouterStatus>,
    custom_target: String,
    apply_all_devices: bool,
    settings_open: bool,
    rules_open: bool,
    confirm_clear_all: bool,
    busy: bool,
    busy_label: String,
    banner: Option<(BannerKind, String)>,
    rx: Option<Receiver<WorkerOutcome>>,
    detected_procs: Vec<DetectedProcess>,
    scan_error: Option<String>,
    scan_busy: bool,
    scan_rx: Option<Receiver<Result<Vec<DetectedProcess>, String>>>,
}

impl DualWanApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_korean_fonts(&cc.egui_ctx);
        cc.egui_ctx.set_visuals(egui::Visuals::light());

        let path = config_file_path();
        let (cfg, password) = load_config(&path);
        let settings_open = password.is_empty();

        let mut app = Self {
            cfg,
            password,
            status: None,
            custom_target: String::new(),
            apply_all_devices: true,
            settings_open,
            rules_open: false,
            confirm_clear_all: false,
            busy: false,
            busy_label: String::new(),
            banner: None,
            rx: None,
            detected_procs: Vec::new(),
            scan_error: None,
            scan_busy: false,
            scan_rx: None,
        };

        app.trigger_process_scan(&cc.egui_ctx);
        if !app.password.is_empty() {
            app.trigger_refresh(&cc.egui_ctx);
        }
        app
    }

    fn ssh_target(&self) -> SshTarget {
        SshTarget {
            host: self.cfg.router_ip.trim().to_string(),
            port: self.cfg.ssh_port,
            username: self.cfg.username.trim().to_string(),
            password: self.password.clone(),
        }
    }

    fn persist_settings(&mut self) {
        let path = config_file_path();
        if let Err(err) = save_config(&path, &self.cfg, &self.password) {
            self.banner = Some((BannerKind::Error, err));
        }
    }

    fn spawn_job<F>(&mut self, ctx: &egui::Context, label: &str, job: F)
    where
        F: FnOnce() -> Result<(RouterStatus, String), String> + Send + 'static,
    {
        if self.busy {
            return;
        }
        self.persist_settings();
        self.busy = true;
        self.busy_label = label.to_string();
        self.confirm_clear_all = false;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let result = job();
            let _ = tx.send(WorkerOutcome { result });
            ctx_clone.request_repaint();
        });
    }

    fn trigger_refresh(&mut self, ctx: &egui::Context) {
        let target = self.ssh_target();
        self.spawn_job(ctx, "공유기 상태 불러오는 중...", move || {
            let st = fetch_router_status(&target)?;
            Ok((st, "공유기 상태를 불러왔습니다!".to_string()))
        });
    }

    fn trigger_pc_safe_mode(&mut self, ctx: &egui::Context, enable: bool) {
        let target = self.ssh_target();
        let pc_ip = self.cfg.pc_ip.trim().to_string();
        let instant = self.cfg.instant_toggle;
        let current_rules = self
            .status
            .as_ref()
            .map(|s| s.rules.clone());

        let label = if enable {
            "은행·게임 안전 모드 켜는 중..."
        } else {
            "초고속 2기가 모드 켜는 중..."
        };

        self.spawn_job(ctx, label, move || {
            let base_rules = match current_rules {
                Some(r) => r,
                None => fetch_router_status(&target)?.rules,
            };

            let updated = if enable {
                enable_pc_safe_mode(&base_rules, &pc_ip)?
            } else {
                disable_pc_safe_mode(&base_rules, &pc_ip)
            };

            let instant_action = if instant {
                Some(InstantPcAction::Enable(enable))
            } else {
                None
            };
            let st = apply_routing_rules(&target, &updated, Some(&pc_ip), instant_action)?;
            let msg = if enable {
                format!("완료! 내 PC({pc_ip})를 1번 회선 안전 모드로 고정했습니다.")
            } else {
                format!("완료! 내 PC({pc_ip})를 초고속 2기가(듀얼 WAN) 모드로 복귀했습니다.")
            };
            Ok((st, msg))
        });
    }

    fn trigger_add_targets(&mut self, ctx: &egui::Context, title: String, domains: Vec<String>, src_scope: String) {
        let target = self.ssh_target();
        let current_rules = self.status.as_ref().map(|s| s.rules.clone());

        self.spawn_job(ctx, &format!("{title} 주소 찾아서 추가하는 중..."), move || {
            let domain_refs: Vec<&str> = domains.iter().map(String::as_str).collect();
            let resolved = resolve_targets_to_rules(&domain_refs, &src_scope, WanUnit::Primary)?;
            let base_rules = match current_rules {
                Some(r) => r,
                None => fetch_router_status(&target)?.rules,
            };
            let (merged, added) = add_rules_dedup(&base_rules, &resolved, MAX_RULES)?;
            if added == 0 {
                let st = fetch_router_status(&target)?;
                return Ok((st, format!("{title} 규칙은 이미 모두 등록되어 있습니다.")));
            }
            let st = apply_routing_rules(&target, &merged, None, None)?;
            Ok((
                st,
                format!("완료! {title} 대역 {added}개를 1번 회선 고정 목록에 추가했습니다."),
            ))
        });
    }

    fn trigger_replace_rules(&mut self, ctx: &egui::Context, label: &str, next_rules: Vec<RoutingRule>, done_msg: String) {
        let target = self.ssh_target();
        self.spawn_job(ctx, label, move || {
            let st = apply_routing_rules(&target, &next_rules, None, None)?;
            Ok((st, done_msg))
        });
    }

    fn trigger_process_scan(&mut self, ctx: &egui::Context) {
        if self.scan_busy {
            return;
        }
        self.scan_busy = true;
        self.scan_error = None;
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let res = scan_running_processes();
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        if let Some(rx) = &self.rx {
            if let Ok(outcome) = rx.try_recv() {
                self.busy = false;
                self.busy_label.clear();
                self.rx = None;
                match outcome.result {
                    Ok((st, msg)) => {
                        self.status = Some(st);
                        self.settings_open = false;
                        self.banner = Some((BannerKind::Success, msg));
                    }
                    Err(err) => {
                        self.banner = Some((BannerKind::Error, err));
                    }
                }
            }
        }
        if let Some(rx) = &self.scan_rx {
            if let Ok(scan_res) = rx.try_recv() {
                self.scan_busy = false;
                self.scan_rx = None;
                match scan_res {
                    Ok(procs) => {
                        self.detected_procs = procs;
                        self.scan_error = None;
                    }
                    Err(err) => {
                        self.scan_error = Some(err);
                    }
                }
            }
        }
    }
}

impl eframe::App for DualWanApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(6.0);
                ui.heading("⚡ ASUS 듀얼 WAN 원클릭 도우미");
                ui.label(
                    egui::RichText::new("은행·게임이 끊길 땐 파란 버튼, 빠른 다운로드할 땐 초록 버튼을 누르세요!")
                        .size(13.5)
                        .color(egui::Color32::from_gray(90)),
                );
                ui.add_space(10.0);

                // 1. Top Status Card
                self.render_status_card(ui, ctx);
                ui.add_space(10.0);

                // Feedback / Progress Banner
                if self.busy {
                    egui::Frame::NONE
                        .fill(egui::Color32::from_rgb(255, 248, 225))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(230, 180, 60)))
                        .corner_radius(8.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(egui::RichText::new(&self.busy_label).strong().size(14.0));
                            });
                        });
                    ui.add_space(8.0);
                } else if let Some((kind, msg)) = &self.banner {
                    let (bg, border, fg) = match kind {
                        BannerKind::Success => (
                            egui::Color32::from_rgb(232, 247, 236),
                            egui::Color32::from_rgb(70, 175, 100),
                            egui::Color32::from_rgb(20, 100, 45),
                        ),
                        BannerKind::Error => (
                            egui::Color32::from_rgb(253, 236, 236),
                            egui::Color32::from_rgb(210, 75, 75),
                            egui::Color32::from_rgb(150, 25, 25),
                        ),
                    };
                    egui::Frame::NONE
                        .fill(bg)
                        .stroke(egui::Stroke::new(1.0_f32, border))
                        .corner_radius(8.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(msg).color(fg).size(13.5));
                        });
                    ui.add_space(8.0);
                }

                // 2. Two Giant Mode Buttons
                self.render_main_buttons(ui, ctx);
                ui.add_space(12.0);

                // 3. Running Process Auto-Detector
                self.render_proc_scan_card(ui, ctx);
                ui.add_space(10.0);

                // 4. Site Presets & Custom Domain Input
                self.render_presets_card(ui, ctx);
                ui.add_space(10.0);

                // 4. Current Rules Drawer
                self.render_rules_card(ui, ctx);
                ui.add_space(10.0);

                // 5. Router Connection Settings
                self.render_connection_card(ui, ctx);
                ui.add_space(10.0);
            });
        });
    }
}

impl DualWanApp {
    fn render_status_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let safe_on = self
            .status
            .as_ref()
            .is_some_and(|st| is_pc_safe_mode(&st.rules, &self.cfg.pc_ip));

        let (bg, border, title_text, title_color) = if self.status.is_none() {
            (
                egui::Color32::from_rgb(245, 246, 248),
                egui::Color32::from_rgb(200, 205, 215),
                "🔌 먼저 아래 [공유기 연결 설정]에 비밀번호를 넣고 연결해 주세요",
                egui::Color32::from_rgb(60, 70, 90),
            )
        } else if safe_on {
            (
                egui::Color32::from_rgb(232, 242, 255),
                egui::Color32::from_rgb(55, 125, 230),
                "🛡️ 현재 상태: 은행·게임 안전 모드 (내 PC 1번 회선 고정 중)",
                egui::Color32::from_rgb(20, 75, 175),
            )
        } else {
            (
                egui::Color32::from_rgb(232, 248, 238),
                egui::Color32::from_rgb(45, 165, 95),
                "🚀 현재 상태: 초고속 2기가 모드 (1G + 1G 듀얼 WAN 작동 중)",
                egui::Color32::from_rgb(18, 115, 55),
            )
        };

        egui::Frame::NONE
            .fill(bg)
            .stroke(egui::Stroke::new(1.5_f32, border))
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(title_text).strong().size(15.5).color(title_color));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let refresh_btn = ui.add_enabled(
                            !self.busy && !self.password.is_empty(),
                            egui::Button::new("🔄 새로고침"),
                        );
                        if refresh_btn.clicked() {
                            self.trigger_refresh(ctx);
                        }
                    });
                });

                if let Some(st) = &self.status {
                    ui.add_space(6.0);
                    let w1 = if st.wan0_connected {
                        format!("🟢 1번 회선: {}", st.wan0_ip)
                    } else {
                        "🔴 1번 회선: 끊김".to_string()
                    };
                    let w2 = if st.wan1_connected {
                        format!("🟢 2번 회선: {}", st.wan1_ip)
                    } else {
                        "🔴 2번 회선: 끊김".to_string()
                    };
                    let hwnat = match st.hwnat_enabled {
                        Some(true) => "⚡ 하드웨어 가속 ON",
                        Some(false) => "🐢 CPU 처리 중",
                        None => "가속 상태 확인됨",
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "{w1}   |   {w2}\n내 PC IP: {}   |   고정 규칙: {} / {MAX_RULES}개   |   {hwnat}",
                            self.cfg.pc_ip,
                            st.rules.len(),
                        ))
                        .size(12.5)
                        .color(egui::Color32::from_gray(55)),
                    );
                }
            });
    }

    fn render_main_buttons(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let can_run = !self.busy && !self.password.is_empty();
        let avail = ui.available_width();
        let btn_width = ((avail - 10.0) / 2.0).max(200.0);

        ui.horizontal(|ui| {
            let safe_btn = egui::Button::new(
                egui::RichText::new("🛡️ 은행·게임 안전 모드 켜기\n\n내 PC만 1번 회선으로 고정!\n은행·결제·게임이 끊길 때 클릭")
                    .color(egui::Color32::WHITE)
                    .size(15.0)
                    .strong(),
            )
            .fill(egui::Color32::from_rgb(37, 99, 235))
            .corner_radius(10.0);

            if ui
                .add_enabled(can_run, safe_btn.min_size(egui::vec2(btn_width, 96.0)))
                .clicked()
            {
                self.trigger_pc_safe_mode(ctx, true);
            }

            ui.add_space(8.0);

            let fast_btn = egui::Button::new(
                egui::RichText::new("🚀 초고속 2기가 모드 켜기\n\n1G + 1G 듀얼 WAN 복귀!\n다운로드·스팀 최대 속도")
                    .color(egui::Color32::WHITE)
                    .size(15.0)
                    .strong(),
            )
            .fill(egui::Color32::from_rgb(22, 163, 74))
            .corner_radius(10.0);

            if ui
                .add_enabled(can_run, fast_btn.min_size(egui::vec2(btn_width, 96.0)))
                .clicked()
            {
                self.trigger_pc_safe_mode(ctx, false);
            }
        });
    }

    fn render_proc_scan_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let can_run = !self.busy && !self.password.is_empty();
        egui::Frame::NONE
            .fill(egui::Color32::from_rgb(245, 249, 255))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(195, 215, 245)))
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("🔍 지금 켜진 게임·프로그램 자동 잡기")
                            .strong()
                            .size(14.5),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let scan_btn = ui.add_enabled(
                            !self.scan_busy,
                            egui::Button::new("🔄 켜진 게임·앱 다시 찾기"),
                        );
                        if scan_btn.clicked() {
                            self.trigger_process_scan(ctx);
                        }
                    });
                });

                ui.label(
                    egui::RichText::new(
                        "💡 던파 모바일처럼 AWS 서버 IP가 실행할 때마다 바뀌는 게임은 위 파란 버튼(🛡️ 은행·게임 안전 모드)을 켜면 100% 안 끊깁니다!",
                    )
                    .size(12.0)
                    .color(egui::Color32::from_rgb(35, 75, 145)),
                );
                ui.add_space(6.0);

                if self.scan_busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("켜져 있는 게임·프로그램 통신 주소를 찾는 중...");
                    });
                } else if let Some(err) = &self.scan_error {
                    ui.label(egui::RichText::new(err).color(egui::Color32::from_rgb(160, 40, 40)));
                } else if self.detected_procs.is_empty() {
                    ui.label("외부 서버와 통신 중인 게임·앱이 아직 보이지 않습니다. 게임을 켠 뒤 [다시 찾기]를 눌러보세요.");
                } else {
                    let procs = self.detected_procs.clone();
                    egui::ScrollArea::vertical().max_height(155.0).show(ui, |ui| {
                        for proc_item in procs {
                            let preview = if proc_item.cidrs.len() <= 2 {
                                proc_item.cidrs.join(", ")
                            } else {
                                format!(
                                    "{}, {} 외 {}개",
                                    proc_item.cidrs[0],
                                    proc_item.cidrs[1],
                                    proc_item.cidrs.len() - 2
                                )
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} — {}개 대역 ({preview})",
                                        proc_item.name,
                                        proc_item.cidrs.len()
                                    ))
                                    .size(12.5),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_enabled(
                                                can_run,
                                                egui::Button::new("➕ 1번 회선 고정"),
                                            )
                                            .clicked()
                                        {
                                            let src = if self.apply_all_devices {
                                                "all".to_string()
                                            } else {
                                                self.cfg.pc_ip.trim().to_string()
                                            };
                                            self.trigger_add_targets(
                                                ctx,
                                                proc_item.name,
                                                proc_item.cidrs,
                                                src,
                                            );
                                        }
                                    },
                                );
                            });
                        }
                    });
                }
            });
    }

    fn render_presets_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let can_run = !self.busy && !self.password.is_empty();
        egui::Frame::NONE
            .fill(egui::Color32::from_rgb(250, 250, 252))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(215, 220, 230)))
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("🏦 2기가를 켜둔 채, 자주 쓰는 은행·게임만 자동으로 1번 회선 고정")
                        .strong()
                        .size(14.5),
                );
                ui.label(
                    egui::RichText::new("아래 버튼을 누르면 해당 사이트 IP 대역만 안전하게 고정됩니다 (최대 32개).")
                        .size(12.0)
                        .color(egui::Color32::from_gray(100)),
                );
                ui.checkbox(
                    &mut self.apply_all_devices,
                    "집 안 모든 기기(PC·노트북·폰)에 공통 적용 (all)",
                );
                ui.add_space(6.0);

                let btn_w = ((ui.available_width() - 8.0) / 2.0).max(180.0);
                for chunk in PRESETS.chunks(2) {
                    ui.horizontal(|ui| {
                        for preset in chunk {
                            let label = format!("{}\n{}", preset.title, preset.subtitle);
                            let btn = egui::Button::new(egui::RichText::new(label).size(12.5))
                                .min_size(egui::vec2(btn_w, 52.0))
                                .corner_radius(8.0);
                            if ui.add_enabled(can_run, btn).clicked() {
                                let domains = preset.domains.iter().map(|s| (*s).to_string()).collect();
                                let src = if self.apply_all_devices {
                                    "all".to_string()
                                } else {
                                    self.cfg.pc_ip.trim().to_string()
                                };
                                self.trigger_add_targets(ctx, preset.title.to_string(), domains, src);
                            }
                        }
                    });
                    ui.add_space(6.0);
                }

                ui.separator();
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("직접 추가:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.custom_target)
                            .hint_text("예: kbstar.com 또는 183.110.0.0/24")
                            .desired_width(250.0),
                    );
                    let add_clicked = ui
                        .add_enabled(
                            can_run && !self.custom_target.trim().is_empty(),
                            egui::Button::new("➕ 안전 목록에 추가"),
                        )
                        .clicked();
                    if add_clicked {
                        let raw = self.custom_target.trim().to_string();
                        self.custom_target.clear();
                        let src = if self.apply_all_devices {
                            "all".to_string()
                        } else {
                            self.cfg.pc_ip.trim().to_string()
                        };
                        self.trigger_add_targets(ctx, raw.clone(), vec![raw], src);
                    }
                });
            });
    }

    fn render_rules_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let count = self.status.as_ref().map_or(0, |s| s.rules.len());
        let can_run = !self.busy && !self.password.is_empty();

        egui::Frame::NONE
            .fill(egui::Color32::from_rgb(250, 250, 252))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(215, 220, 230)))
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let arrow = if self.rules_open { "▼" } else { "▶" };
                    if ui
                        .button(format!("{arrow} 📋 현재 등록된 안전 고정 규칙 ({count} / {MAX_RULES}개)"))
                        .clicked()
                    {
                        self.rules_open = !self.rules_open;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if count > 0 {
                            if self.confirm_clear_all {
                                if ui
                                    .add_enabled(
                                        can_run,
                                        egui::Button::new(
                                            egui::RichText::new("정말 전체 삭제!").color(egui::Color32::RED),
                                        ),
                                    )
                                    .clicked()
                                {
                                    self.confirm_clear_all = false;
                                    self.trigger_replace_rules(
                                        ctx,
                                        "규칙 전체 초기화 중...",
                                        Vec::new(),
                                        "모든 라우팅 규칙을 초기화했습니다.".to_string(),
                                    );
                                }
                                if ui.button("취소").clicked() {
                                    self.confirm_clear_all = false;
                                }
                            } else {
                                if ui.add_enabled(can_run, egui::Button::new("🗑️ 전체 초기화")).clicked() {
                                    self.confirm_clear_all = true;
                                }
                                if ui.add_enabled(can_run, egui::Button::new("🧹 겹치는 규칙 정리")).clicked() {
                                    if let Some(st) = &self.status {
                                        let (kept, removed) = prune_covered_rules(&st.rules);
                                        if removed.is_empty() {
                                            self.banner = Some((
                                                BannerKind::Success,
                                                "중복되거나 겹치는 규칙이 없습니다!".to_string(),
                                            ));
                                        } else {
                                            self.trigger_replace_rules(
                                                ctx,
                                                "겹치는 옛날 규칙 정리 중...",
                                                kept,
                                                format!(
                                                    "완료! 겹치는 규칙 {}개를 재부팅 없이 정리했습니다.",
                                                    removed.len()
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    });
                });

                if self.rules_open {
                    ui.add_space(6.0);
                    if let Some(st) = self.status.clone() {
                        if st.rules.is_empty() {
                            ui.label("등록된 규칙이 없습니다. 현재 모든 트래픽이 초고속 2기가(1:1 부하 분산)로 나갑니다.");
                        } else {
                            let mut remove_idx: Option<usize> = None;
                            egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                for (idx, rule) in st.rules.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        ui.label(format!("{:>2}. {}", idx + 1, rule));
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .add_enabled(can_run, egui::Button::new("삭제"))
                                                    .clicked()
                                                {
                                                    remove_idx = Some(idx);
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                            if let Some(idx) = remove_idx {
                                let mut next = st.rules;
                                let removed = next.remove(idx);
                                self.trigger_replace_rules(
                                    ctx,
                                    "선택한 규칙 삭제 중...",
                                    next,
                                    format!("규칙을 삭제했습니다: {removed}"),
                                );
                            }
                        }
                    } else {
                        ui.label("공유기에 연결하면 현재 저장된 규칙 목록이 표시됩니다.");
                    }
                }
            });
    }

    fn render_connection_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::Frame::NONE
            .fill(egui::Color32::from_rgb(246, 247, 250))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(210, 215, 225)))
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                let arrow = if self.settings_open { "▼" } else { "▶" };
                if ui.button(format!("{arrow} ⚙️ 공유기 연결 설정 ({}:{})", self.cfg.router_ip, self.cfg.ssh_port)).clicked() {
                    self.settings_open = !self.settings_open;
                }

                if self.settings_open {
                    ui.add_space(8.0);
                    egui::Grid::new("conn_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                        ui.label("공유기 IP:");
                        ui.add(egui::TextEdit::singleline(&mut self.cfg.router_ip).desired_width(180.0));
                        ui.end_row();

                        ui.label("SSH 포트:");
                        let mut port_str = self.cfg.ssh_port.to_string();
                        if ui.add(egui::TextEdit::singleline(&mut port_str).desired_width(90.0)).changed() {
                            if let Ok(p) = port_str.trim().parse::<u16>() {
                                self.cfg.ssh_port = p;
                            }
                        }
                        ui.end_row();

                        ui.label("내 PC IP:");
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.cfg.pc_ip).desired_width(150.0));
                            if ui.button("자동 찾기").clicked() {
                                self.cfg.pc_ip = detect_local_pc_ip(self.cfg.router_ip.trim());
                            }
                        });
                        ui.end_row();

                        ui.label("관리자 아이디:");
                        ui.add(egui::TextEdit::singleline(&mut self.cfg.username).desired_width(180.0));
                        ui.end_row();

                        ui.label("관리자 비밀번호:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.password)
                                .password(true)
                                .desired_width(180.0),
                        );
                        ui.end_row();
                    });

                    ui.add_space(4.0);
                    ui.checkbox(&mut self.cfg.remember_password, "비밀번호 안전하게 기억하기 (Windows 암호화 저장)");
                    ui.checkbox(
                        &mut self.cfg.instant_toggle,
                        "⚡ 안전 모드 / 2기가 모드 전환 시 인터넷 끊김 없이 0.1초 즉시 전환",
                    );
                    ui.add_space(6.0);

                    if ui
                        .add_enabled(
                            !self.busy && !self.password.is_empty(),
                            egui::Button::new("🔌 공유기 연결 & 상태 불러오기").min_size(egui::vec2(220.0, 34.0)),
                        )
                        .clicked()
                    {
                        self.trigger_refresh(ctx);
                    }
                }
            });
    }
}

fn install_korean_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let korean_candidates = [
        r"C:\Windows\Fonts\malgun.ttf",
        r"C:\Windows\Fonts\malgunbd.ttf",
        r"C:\Windows\Fonts\gulim.ttc",
    ];
    for path in korean_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                "korean_ui".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "korean_ui".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "korean_ui".to_owned());
            break;
        }
    }
    if let Ok(emoji_bytes) = fs::read(r"C:\Windows\Fonts\seguiemj.ttf") {
        fonts.font_data.insert(
            "win_emoji".to_owned(),
            egui::FontData::from_owned(emoji_bytes).into(),
        );
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .push("win_emoji".to_owned());
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_config_defaults_and_presets_nonempty() {
        assert!(!PRESETS.is_empty());
        let cfg = AppConfig::default();
        assert_eq!(cfg.router_ip, "192.168.50.1");
        assert_eq!(cfg.ssh_port, 22);
    }

    #[test]
    fn detects_openssh_askpass_invocation_without_flag() {
        let prompt_args = vec![
            "asus-dualwan-helper.exe".to_string(),
            "admin@192.168.50.1's password: ".to_string(),
        ];
        assert!(is_askpass_invocation(&prompt_args, true, true));
        assert!(is_askpass_invocation(&prompt_args, false, true));
        assert!(!is_askpass_invocation(&prompt_args, false, false));

        let normal_args = vec!["asus-dualwan-helper.exe".to_string()];
        assert!(!is_askpass_invocation(&normal_args, false, false));
    }
}
