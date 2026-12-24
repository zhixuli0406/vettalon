//! `vettalon toolchain audit | pin | pins`. Exit codes of `audit`: `0` no
//! finding at or above `--fail-on` and the audit is complete, `1` at least
//! one such finding, `2` the audit is incomplete (unless
//! `--allow-incomplete`), or an argument, I/O or pin-store error. `pin`:
//! `1` when refused.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::capabilities::{
    Capability, analyze_capability_flows, capability_strings, extract_item_capabilities,
};
use super::discover::{Discovered, Discovery, discover};
use super::finding_window::{FindingWindow, Retention};
use super::pins::{self, PinRecord, PinStore};
use super::report::{
    PinState, ReportFinding, ReportItem, ReportScope, ReportSummary, ToolchainReport,
    severity_counts,
};
use super::{
    DEFAULT_MAX_FILE_BYTES, Kind, PathDisplay, RULES_VERSION, RawFinding, SCHEMA, SECRET_EXCERPT,
    Scope, Selection, clean_text, mcp, rules, rules_files, sarif,
};
use super::{package_commands, package_rules};
use crate::audit::schema::Severity;
use crate::hunt::{
    osv::{HttpOsvClient, OsvClient},
    registry::{HttpGet, HttpRegistryGet},
};
use crate::tr;

/// Paths listed per category in a PN001 message.
const MAX_FINDINGS_PER_FILE: usize = 2_048;
const MAX_FINDINGS: usize = 50_000;

#[derive(Clone, Copy, Default)]
struct ItemRisk {
    high: bool,
    dependency_tree: bool,
}

impl ItemRisk {
    fn requires_acceptance(self, incomplete: bool) -> bool {
        incomplete || self.high || self.dependency_tree
    }
}

struct FindingCollector {
    retained: FindingWindow<(usize, RawFinding)>,
    risks: Vec<ItemRisk>,
    highest: Option<Severity>,
    clipped: HashSet<usize>,
}

impl FindingCollector {
    fn new(items: usize, per_file: usize, total: usize) -> Self {
        Self {
            retained: FindingWindow::new(per_file, total),
            risks: vec![ItemRisk::default(); items],
            highest: None,
            clipped: HashSet::new(),
        }
    }

    fn record(&mut self, item: usize, finding: RawFinding) {
        let file = finding.file.clone();
        self.record_expected(
            item,
            file.as_deref(),
            finding.severity,
            finding.rule,
            || finding,
        );
    }

    fn record_expected(
        &mut self,
        item: usize,
        file: Option<&std::path::Path>,
        severity: Severity,
        rule: &str,
        create: impl FnOnce() -> RawFinding,
    ) {
        self.highest = self.highest.max(Some(severity));
        self.risks[item].high |= severity >= Severity::High;
        self.risks[item].dependency_tree |= rule == "TC011";
        match self.retained.push(file, severity, || (item, create())) {
            Retention::Kept => {}
            Retention::Rejected => {
                self.clipped.insert(item);
            }
            Retention::Evicted((discarded, _)) => {
                self.clipped.insert(discarded);
            }
        }
    }
}

const MAX_LISTED_PATHS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Sarif,
}

impl Format {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Format::Text),
            "json" => Ok(Format::Json),
            "sarif" => Ok(Format::Sarif),
            other => Err(format!(
                "--format must be text, json or sarif (got {other:?})"
            )),
        }
    }
}

/// `--fail-on`: `none` disables the gate.
pub fn parse_fail_on(value: &str) -> Result<Option<Severity>, String> {
    if value.trim().eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    value.parse::<Severity>().map(Some)
}

pub struct AuditOptions {
    pub selection: Selection,
    pub format: Format,
    pub out: Option<PathBuf>,
    pub fail_on: Option<Severity>,
    /// Exit by `--fail-on` alone, even when the audit is incomplete.
    pub allow_incomplete: bool,
    pub online: bool,
    pub max_file_bytes: u64,
    pub exclude_scopes: Vec<String>,
}

/// Discovery plus every rule except the pin rules.
struct Analysis {
    disc: Discovery,
    capabilities: Vec<Vec<Capability>>,
    /// `(item index, finding)`.
    findings: Vec<(usize, RawFinding)>,
    risks: Vec<ItemRisk>,
    highest: Option<Severity>,
    incomplete: Vec<String>,
    private_packages: BTreeSet<String>,
}

/// Findings in a secret-bearing file keep their rule, severity and location;
/// the excerpt is a fixed placeholder and the content-derived message is
/// replaced by the rule's description.
fn withhold(findings: &mut [RawFinding]) {
    for f in findings {
        f.excerpt = SECRET_EXCERPT.to_string();
        if let Some((_, _, desc)) = sarif::RULES.iter().find(|r| r.0 == f.rule) {
            f.message = format!("{desc} (secret-bearing file; details withheld)");
        }
    }
}

fn scan_item(
    item: &Discovered,
    disc: &Discovery,
) -> (Vec<RawFinding>, rules::RuleOutcome, Vec<Capability>) {
    let mut out = item.read_findings.clone();
    let mut outcome = item.read_outcome;
    for t in &item.texts {
        let mut found = Vec::new();
        if item.is_structured(t) {
            outcome.merge(rules::scan_hidden(&t.path, &t.text, &mut found));
        } else {
            outcome.merge(rules::scan_text_in(
                &t.path,
                std::path::Path::new(&t.rel),
                &t.text,
                item.kind == Kind::Rules || t.is_instruction(),
                &mut found,
            ));
            if item.kind == Kind::Rules {
                outcome.merge(rules_files::tamper_scan(&t.path, &t.text, &mut found));
                let denials: Vec<_> = disc
                    .user_denials
                    .get(&item.agent)
                    .into_iter()
                    .chain(
                        (item.scope == Scope::Project)
                            .then(|| disc.project_denials.get(&item.agent))
                            .flatten(),
                    )
                    .collect();
                if let Some(gap) = rules_files::soft_gap(&t.path, &t.text, &denials) {
                    found.push(gap);
                }
            }
        }
        if t.secret {
            withhold(&mut found);
        }
        out.append(&mut found);
    }
    let structured_start = out.len();
    for h in &item.hooks {
        outcome.merge(rules::scan_command(
            Some(h.file.as_path()),
            h.line,
            &h.text,
            &mut out,
        ));
    }
    for d in &item.descriptions {
        outcome.merge(rules::scan_description(&d.file, d.line, &d.text, &mut out));
    }
    for s in &item.mcp {
        outcome.merge(mcp::entry_rules(&s.entry, &s.file, s.line, &mut out));
    }
    let capabilities = extract_item_capabilities(item, &out, structured_start);
    match item.kind {
        Kind::Plugin => withhold(&mut out[structured_start..]),
        Kind::Settings => {
            for finding in out.iter_mut().filter(|f| f.rule.starts_with("TC")) {
                withhold(std::slice::from_mut(finding));
            }
        }
        _ => {}
    }

    (out, outcome, capabilities)
}

async fn analyze(
    sel: &Selection,
    max_file_bytes: u64,
    online: Option<(&dyn HttpGet, &impl OsvClient)>,
    now: chrono::DateTime<chrono::Utc>,
    display: &PathDisplay,
    exclude_scopes: &[String],
    mal_dir: &Path,
) -> Analysis {
    let mut disc = discover(sel, max_file_bytes, display);
    let mut collector =
        FindingCollector::new(disc.items.len(), MAX_FINDINGS_PER_FILE, MAX_FINDINGS);
    let mut user_registries = crate::hunt::package_intel::PrivateRegistries::default();
    if online.is_some() && disc.items.iter().any(|item| item.scope == Scope::User) {
        user_registries.read_npmrc(&sel.home, "user_registry_config_unreadable");
    }
    let mut uses = Vec::new();
    let mut capabilities = Vec::with_capacity(disc.items.len());
    for i in 0..disc.items.len() {
        let item = &disc.items[i];
        let (local, outcome, mut caps) = scan_item(item, &disc);
        collector.highest = collector.highest.max(outcome.highest);
        collector.risks[i].high |= outcome
            .highest
            .is_some_and(|severity| severity >= Severity::High);
        collector.risks[i].dependency_tree |= outcome.has_tc011;
        for finding in local {
            collector.record(i, finding);
        }
        let mut package_limited = false;
        let mut command_limited = false;
        let mut add_use = |line,
                           file: &std::path::Path,
                           package: crate::hunt::package_intel::Package,
                           mcp,
                           private,
                           secret,
                           negated| {
            let private = private
                || (item.scope == Scope::User
                    && user_registries.contains(package.ecosystem, &package.name));
            if uses.len() < 20_000 {
                uses.push(package_rules::Use {
                    item: i,
                    file: file.to_path_buf(),
                    line,
                    package,
                    mcp,
                    private,
                    secret,
                    negated,
                });
            } else {
                package_limited = true;
            }
        };
        for s in &item.mcp {
            let inline = mcp::inline_secrets(&s.entry, &s.file, s.line, |finding| {
                collector.record_expected(i, Some(&s.file), Severity::Medium, "MC004", finding);
            });
            if inline && !caps.contains(&Capability::SecretRead) {
                caps.push(Capability::SecretRead);
                caps.sort_unstable();
            }
            if let Some(command) = s.entry.command() {
                let (launches, limited) = super::launchers::packages(command, &s.entry.args());
                command_limited |= limited;
                for (launch, private) in launches {
                    if let Some(package) = package_commands::launch_package(&launch) {
                        let private = private || s.entry.has_private_registry(package.ecosystem);
                        add_use(s.line, &s.file, package, true, private, false, false);
                    } else if launch.registry == mcp::Registry::Npm
                        && !crate::hunt::package_intel::spec::direct_reference(&launch.spec)
                    {
                        collector.record(i, package_rules::invalid(&s.file, s.line, &launch.spec));
                    }
                }
            }
        }
        for text in &item.texts {
            if item.kind == Kind::Rules || (item.kind == Kind::Skill && text.is_instruction()) {
                command_limited |= package_commands::scan_instructions(
                    &text.text,
                    |line, package, private, negated| {
                        add_use(
                            Some(line),
                            &text.path,
                            package,
                            false,
                            private,
                            text.secret,
                            negated,
                        );
                    },
                );
            }
        }
        for hook in &item.hooks {
            for (offset, text) in hook.text.lines().enumerate() {
                command_limited |= package_commands::scan_line(text, |package, private| {
                    add_use(
                        hook.line.map(|line| line + offset),
                        &hook.file,
                        package,
                        false,
                        private,
                        matches!(item.kind, Kind::Settings | Kind::Plugin),
                        false,
                    );
                });
            }
        }
        if command_limited || package_limited {
            disc.items[i]
                .incomplete
                .push("package_command_limit_reached".into());
        }
        capabilities.push(caps);
        if outcome.truncated {
            disc.items[i]
                .incomplete
                .push("rule_finding_limit_reached".into());
        }
    }
    let private =
        crate::hunt::package_intel::PrivateRegistries::project(&sel.project, exclude_scopes);
    let packages = package_rules::check(
        &uses,
        &private,
        mal_dir,
        online,
        now,
        |site, mut finding| {
            if site.secret {
                withhold(std::slice::from_mut(&mut finding));
            }
            collector.record(site.item, finding);
        },
    )
    .await;
    for (i, finding) in mcp::shadowing(&disc.items) {
        collector.record(i, finding);
    }
    for &i in &collector.clipped {
        disc.items[i]
            .incomplete
            .push("finding_limit_reached".into());
    }
    let mut incomplete = disc.incomplete.clone();
    if collector.retained.limited {
        incomplete.push("finding_limit_reached".into());
    }
    incomplete.extend(packages.incomplete);
    if online.is_some() && !uses.is_empty() {
        incomplete.extend(private.uncertain);
        incomplete.extend(user_registries.uncertain);
    }
    for item in &disc.items {
        incomplete.extend(item.incomplete.iter().map(|r| format!("{}: {r}", item.id)));
    }
    incomplete.sort_unstable();
    incomplete.dedup();
    Analysis {
        disc,
        capabilities,
        findings: collector.retained.into_ordered(),
        risks: collector.risks,
        highest: collector.highest,
        incomplete,
        private_packages: packages.private_packages,
    }
}

/// Display path of the project, the pin key of project-scope items.
fn project_key(item: &Discovered, project: &str) -> Option<String> {
    (item.scope == Scope::Project).then(|| project.to_string())
}

fn project_display(sel: &Selection, display: &PathDisplay) -> String {
    display.show(
        &sel.project
            .canonicalize()
            .unwrap_or_else(|_| sel.project.clone()),
    )
}

fn listed(label: &str, paths: &[String]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let mut shown: Vec<&str> = paths
        .iter()
        .take(MAX_LISTED_PATHS)
        .map(String::as_str)
        .collect();
    let more = paths.len().saturating_sub(MAX_LISTED_PATHS);
    let extra = if more > 0 {
        format!(" (+{more} more)")
    } else {
        String::new()
    };
    shown.sort();
    Some(format!("{label}: {}{extra}", shown.join(", ")))
}

fn pn001(item: &Discovered, pin: &PinRecord) -> RawFinding {
    let d = pins::diff(&pin.files, &item.files);
    let what = if item.kind == Kind::Mcp {
        "fields"
    } else {
        "files"
    };
    let parts: Vec<String> = [
        listed("modified", &d.modified),
        listed("added", &d.added),
        listed("removed", &d.removed),
    ]
    .into_iter()
    .flatten()
    .collect();
    let detail = if parts.is_empty() {
        "hash differs".to_string()
    } else {
        format!("changed {what}: {}", parts.join("; "))
    };
    RawFinding::new(
        "PN001",
        Severity::Medium,
        Some(item.path.as_path()),
        None,
        &format!("changed since pin ({}): {detail}", pin.pinned_at),
        "",
    )
}

/// Pin state and findings from a single lookup of the item's baseline.
fn pin_state(
    item: &Discovered,
    store: &PinStore,
    project: &str,
    capabilities: &[Capability],
) -> (PinState, [Option<RawFinding>; 2]) {
    let key = project_key(item, project);
    match store.find(&item.id, key.as_deref()) {
        Some(pin) if pin.hash == item.hash => (PinState::Match, [None, None]),
        Some(pin) => {
            let added = pin.added_high_risk(capabilities);
            let escalation = (!added.is_empty()).then(|| {
                RawFinding::new(
                    "PN004",
                    Severity::High,
                    Some(&item.path),
                    None,
                    &format!(
                        "high-risk capabilities added since pin: {}",
                        added.join(", ")
                    ),
                    "",
                )
            });
            (PinState::Changed, [Some(pn001(item, pin)), escalation])
        }
        None => (
            PinState::Unpinned,
            [
                Some(RawFinding::new(
                    "PN002",
                    Severity::Info,
                    Some(item.path.as_path()),
                    None,
                    "not pinned (record it with `vettalon toolchain pin`)",
                    "",
                )),
                None,
            ],
        ),
    }
}

/// Whether a pin belongs to what this run discovers.
fn pin_in_selection(pin: &PinRecord, sel: &Selection, project: &str) -> bool {
    sel.wants(pin.agent, pin.scope)
        && (pin.scope == Scope::User || pin.project.as_deref() == Some(project))
}

fn build_report(
    sel: &Selection,
    a: &mut Analysis,
    store: &PinStore,
    online: bool,
    display: &PathDisplay,
) -> ToolchainReport {
    let project = project_display(sel, display);
    let mut raw = std::mem::take(&mut a.findings);
    let mut items = Vec::new();
    for (i, item) in a.disc.items.iter().enumerate() {
        let (pin, findings) = pin_state(item, store, &project, &a.capabilities[i]);
        raw.extend(findings.into_iter().flatten().map(|finding| (i, finding)));
        items.push(ReportItem {
            id: item.id.clone(),
            agent: item.agent,
            kind: item.kind,
            scope: item.scope,
            path: display.show(&item.path),
            hash: item.hash.clone(),
            pin,
            files: if item.kind == Kind::Mcp {
                1
            } else {
                item.files.len()
            },
            complete: item.incomplete.is_empty(),
            incomplete_reasons: item.incomplete.clone(),
            capabilities: capability_strings(&a.capabilities[i]),
        });
    }
    raw.sort_by(|(ia, fa), (ib, fb)| {
        ia.cmp(ib)
            .then(fb.severity.cmp(&fa.severity))
            .then(fa.rule.cmp(fb.rule))
            .then(fa.file.cmp(&fb.file))
            .then(fa.line.cmp(&fb.line))
    });
    let mut counters: HashMap<(String, String), usize> = HashMap::new();
    let mut findings: Vec<ReportFinding> = Vec::new();
    let mut push = |item_id: &str, f: RawFinding, file: Option<String>| {
        let n = counters
            .entry((f.rule.to_string(), item_id.to_string()))
            .or_insert(0);
        *n += 1;
        findings.push(ReportFinding {
            id: format!("{}:{item_id}:{n}", f.rule),
            rule: f.rule.to_string(),
            severity: f.severity,
            item: item_id.to_string(),
            file,
            line: f.line,
            message: f.message,
            excerpt: f.excerpt,
            package: f.package,
        });
    };
    for (i, f) in raw {
        let file = f.file.as_deref().map(|p| display.show(p));
        push(a.disc.items[i].id.as_str(), f, file);
    }
    for pin in store
        .pins
        .iter()
        .filter(|p| pin_in_selection(p, sel, &project))
    {
        let present = a
            .disc
            .items
            .iter()
            .any(|it| pin.matches(&it.id, project_key(it, &project).as_deref()));
        if !present {
            // Pin fields come from a file on disk: validated on load and
            // cleaned again here before they reach any output.
            let f = RawFinding::new(
                "PN003",
                Severity::Info,
                None,
                None,
                &format!(
                    "pinned item no longer discovered (pinned {})",
                    pin.pinned_at
                ),
                "",
            );
            push(&clean_text(&pin.id), f, Some(clean_text(&pin.path)));
        }
    }
    let graph = analyze_capability_flows(&a.disc.items, &a.capabilities);
    for chain in &graph.chains {
        let item = format!("{}:composition", chain.agent.as_str());
        findings.push(ReportFinding {
            id: format!("{}:{item}:1", chain.rule),
            rule: chain.rule.clone(),
            severity: chain.severity,
            item,
            file: None,
            line: None,
            message: super::message(&chain.summary),
            excerpt: String::new(),
            package: None,
        });
    }
    let highest = a.highest.max(findings.iter().map(|f| f.severity).max());
    let mut incomplete = std::mem::take(&mut a.incomplete);
    clip_report_findings(
        &mut items,
        &mut findings,
        &mut incomplete,
        MAX_FINDINGS_PER_FILE,
        MAX_FINDINGS,
    );
    let summary = ReportSummary {
        items: items.len(),
        findings_by_severity: severity_counts(&findings),
        complete: incomplete.is_empty(),
        incomplete_reasons: incomplete,
    };
    ToolchainReport {
        schema: SCHEMA.into(),
        vettalon_version: env!("CARGO_PKG_VERSION").into(),
        rules_version: RULES_VERSION.into(),
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        scope: ReportScope {
            agents: sel.agents.clone(),
            scopes: sel.scopes.clone(),
            project,
        },
        online,
        private_packages: std::mem::take(&mut a.private_packages),
        items,
        findings,
        capability_graph: (!graph.nodes.is_empty()).then_some(graph),
        summary,
        highest_severity: highest,
    }
}

fn clip_report_findings(
    items: &mut [ReportItem],
    findings: &mut Vec<ReportFinding>,
    incomplete: &mut Vec<String>,
    per_file: usize,
    limit: usize,
) {
    let too_many_in_file = {
        let mut counts = HashMap::new();
        findings
            .iter()
            .filter_map(|f| f.file.as_deref())
            .any(|file| {
                let count = counts.entry(file).or_insert(0);
                *count += 1;
                *count > per_file
            })
    };
    if findings.len() <= limit && !too_many_in_file {
        return;
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut counts = HashMap::new();
    let mut affected = HashSet::new();
    let mut total = 0;
    findings.retain(|finding| {
        let keep = total < limit
            && finding.file.as_ref().is_none_or(|file| {
                let count = counts.entry(file.clone()).or_insert(0);
                if *count >= per_file {
                    return false;
                }
                *count += 1;
                true
            });
        if keep {
            total += 1;
        } else {
            affected.insert(finding.item.clone());
        }
        keep
    });
    for item in items.iter_mut().filter(|item| affected.contains(&item.id)) {
        item.complete = false;
        let reason = "finding_limit_reached";
        if !item
            .incomplete_reasons
            .iter()
            .any(|existing| existing == reason)
        {
            item.incomplete_reasons.push(reason.into());
            incomplete.push(format!("{}: {reason}", item.id));
        }
    }
    if !incomplete
        .iter()
        .any(|reason| reason == "finding_limit_reached")
    {
        incomplete.push("finding_limit_reached".into());
    }
}

/// The checked pin store directory (not a symlink, not inside the project,
/// owner/mode checked) with the local HMAC key loaded or created.
fn open_store(sel: &Selection) -> Result<PathBuf, String> {
    let dir = pins::checked_store_dir(&crate::util::vettalon_home(), &sel.project, &sel.home)?;
    let key = pins::load_or_create_key(&dir)?;
    super::set_hash_key(key)?;
    Ok(dir)
}

fn fail(msg: &str) -> i32 {
    eprintln!("[vettalon] {}", super::clean_text(msg));
    2
}

fn emit(text: &str, out: Option<crate::remediation::NewOutput>) -> i32 {
    match out {
        Some(p) => {
            let path = p.path().to_path_buf();
            match p.write_text(text) {
                Ok(()) => {
                    eprintln!(
                        "[vettalon] {}",
                        tr!("已寫入 {}", "wrote {}", path.display())
                    );
                    0
                }
                Err(e) => fail(&e),
            }
        }
        None => {
            print!("{text}");
            0
        }
    }
}

/// `vettalon toolchain audit`.
pub async fn cmd_audit(opts: AuditOptions) -> i32 {
    cmd_audit_with_policy(opts, None).await
}

pub async fn cmd_audit_with_policy(
    opts: AuditOptions,
    mut policy: Option<crate::policy::Effective>,
) -> i32 {
    if opts.max_file_bytes == 0 {
        return fail("--max-file-bytes must be at least 1");
    }
    let output = match opts
        .out
        .as_deref()
        .map(crate::remediation::preflight_new_output)
        .transpose()
    {
        Ok(output) => output,
        Err(e) => return fail(&e),
    };
    let http = opts.online.then(HttpRegistryGet::for_package_names);
    let osv = opts.online.then(HttpOsvClient::new);
    let allowed = policy
        .as_ref()
        .and_then(|policy| policy.repo.registries.allowed_registries.clone());
    let registry = http
        .as_ref()
        .zip(allowed.as_deref())
        .map(|(client, allowed)| crate::policy::registry::RegistryHttp {
            client,
            allowed,
            blocked: Default::default(),
        });
    let http = registry
        .as_ref()
        .map(|client| client as &dyn HttpGet)
        .or_else(|| http.as_ref().map(|client| client as &dyn HttpGet));
    let online = http.zip(osv.as_ref());
    let (report, mut policy_exit) = match audit_report_with_policy(
        &opts,
        &crate::util::vettalon_home(),
        online,
        chrono::Utc::now(),
        policy.as_mut(),
    )
    .await
    {
        Ok(result) => result,
        Err(error) => return fail(&error),
    };
    let mut gates = false;
    if let Some(policy) = &mut policy {
        if registry.is_some_and(|client| client.blocked.load(std::sync::atomic::Ordering::Relaxed))
        {
            policy.record(
                "registry",
                "blocked",
                "registry origin is absent from the allowlist",
            );
            policy_exit = policy_exit.max(1);
        }
        let prefix = report.scope.project.trim_end_matches('/');
        for finding in &report.findings {
            let repository_path = finding
                .file
                .as_deref()
                .and_then(|path| path.strip_prefix(prefix))
                .and_then(|path| path.strip_prefix('/'));
            let severity = policy.finding(
                &finding.id,
                &finding.rule,
                repository_path,
                finding.package.as_deref(),
                finding.severity,
            );
            gates |= opts
                .fail_on
                .zip(severity)
                .is_some_and(|(threshold, severity)| severity >= threshold);
        }
        let identity_restricted = policy.repo.allowlist.mcp.is_some()
            || policy.repo.allowlist.packages.is_some()
            || policy.repo.denylist.mcp.is_some()
            || policy.repo.denylist.packages.is_some();
        let identity_incomplete = identity_restricted
            && report
                .summary
                .incomplete_reasons
                .iter()
                .any(|reason| !crate::policy::package_intel_issue(reason));
        if identity_incomplete
            || (!report.summary.complete && !opts.allow_incomplete && policy_exit == 0 && !gates)
        {
            policy_exit = 2;
        }
        policy.finish(policy_exit.max(i32::from(gates)), None);
    }
    let audit = policy.as_ref().map(|policy| &policy.audit);
    let text = match opts.format {
        Format::Text => super::report::render_text_with_policy(
            &report,
            opts.fail_on,
            opts.allow_incomplete,
            audit,
        ),
        Format::Json if audit.is_none() => match serde_json::to_string_pretty(&report) {
            Ok(s) => s + "\n",
            Err(e) => return fail(&e.to_string()),
        },
        Format::Json => match serde_json::to_value(&report).and_then(|value| {
            serde_json::to_string_pretty(&crate::policy::audit_json(value, audit, false))
        }) {
            Ok(s) => s + "\n",
            Err(e) => return fail(&e.to_string()),
        },
        Format::Sarif => sarif::render_with_policy(&report, audit),
    };
    // The report is printed or written first; the exit code then reflects
    // the gate and, unless --allow-incomplete, completeness.
    match emit(&text, output) {
        0 if audit.is_some() => policy_exit.max(i32::from(gates)),
        0 => report.exit_code(opts.fail_on, opts.allow_incomplete),
        code => code,
    }
}

/// Build an audit report with an explicit clock and package metadata clients.
pub async fn audit_report(
    opts: &AuditOptions,
    vettalon_home: &Path,
    online: Option<(&dyn HttpGet, &impl OsvClient)>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ToolchainReport, String> {
    audit_report_with_policy(opts, vettalon_home, online, now, None)
        .await
        .map(|(report, _)| report)
}

async fn audit_report_with_policy(
    opts: &AuditOptions,
    vettalon_home: &Path,
    online: Option<(&dyn HttpGet, &impl OsvClient)>,
    now: chrono::DateTime<chrono::Utc>,
    mut policy: Option<&mut crate::policy::Effective>,
) -> Result<(ToolchainReport, i32), String> {
    if opts.max_file_bytes == 0 {
        return Err("--max-file-bytes must be at least 1".into());
    }
    let dir =
        pins::checked_store_dir(vettalon_home, &opts.selection.project, &opts.selection.home)?;
    super::set_hash_key(pins::load_or_create_key(&dir)?)?;
    let store = pins::load(&dir)?;
    let display = PathDisplay::new(&opts.selection.home);
    let mut analysis = analyze(
        &opts.selection,
        opts.max_file_bytes,
        online,
        now,
        &display,
        &opts.exclude_scopes,
        &vettalon_home.join("mal-index"),
    )
    .await;
    let mut exit = 0;
    if let Some(policy) = policy.as_mut() {
        for item in &analysis.disc.items {
            for (index, server) in item.mcp.iter().enumerate() {
                exit = exit.max(server.entry.check_policy(
                    &opts.selection.project,
                    &format!("mcp:{}:{}", item.id, index + 1),
                    policy,
                ));
            }
        }
    }
    Ok((
        build_report(
            &opts.selection,
            &mut analysis,
            &store,
            online.is_some(),
            &display,
        ),
        exit,
    ))
}

/// `vettalon toolchain pin`.
pub async fn cmd_pin(sel: Selection, ids: Vec<String>, accept_risk: bool) -> i32 {
    let dir = match open_store(&sel) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    let mut store = match pins::load(&dir) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let display = PathDisplay::new(&sel.home);
    let mut a = analyze(
        &sel,
        DEFAULT_MAX_FILE_BYTES,
        None::<(&dyn HttpGet, &HttpOsvClient)>,
        chrono::Utc::now(),
        &display,
        &[],
        &crate::util::vettalon_home().join("mal-index"),
    )
    .await;
    let report = (!accept_risk).then(|| build_report(&sel, &mut a, &store, false, &display));
    let items = &a.disc.items;
    let selected: Vec<usize> = if ids.is_empty() {
        (0..items.len()).collect()
    } else {
        let mut out = Vec::new();
        for id in &ids {
            match items.iter().position(|it| &it.id == id) {
                Some(i) => out.push(i),
                None => {
                    return fail(&format!(
                        "no discovered item has id {:?}",
                        pins::safe_mcp_pin_id(id)
                    ));
                }
            }
        }
        out
    };
    // TC011: dependency trees are hashed by size/mode only, so a same-size
    // replacement inside one would never be detected.
    if let Some(report) = &report
        && selected
            .iter()
            .any(|&i| a.risks[i].requires_acceptance(!report.items[i].complete))
    {
        let risky = selected
            .iter()
            .copied()
            .filter(|&i| a.risks[i].high || !report.items[i].complete)
            .collect::<Vec<_>>();
        let dep_trees = selected
            .iter()
            .copied()
            .filter(|&i| a.risks[i].dependency_tree && !a.risks[i].high && report.items[i].complete)
            .collect::<Vec<_>>();
        if !risky.is_empty() {
            eprintln!(
                "[vettalon] {}",
                tr!(
                    "拒絕釘選（有 high/critical 發現或內容不完整；確認後可加 --accept-risk）：",
                    "refusing to pin (high/critical finding or incomplete content; add --accept-risk after review):"
                )
            );
            for i in risky {
                eprintln!("  - {}", super::clean_text(&items[i].id));
            }
        }
        if !dep_trees.is_empty() {
            eprintln!(
                "[vettalon] {}",
                tr!(
                    "拒絕釘選（相依目錄僅以大小/權限追蹤，同大小的內容替換不會被偵測；確認後可加 --accept-risk）：",
                    "refusing to pin (dependency trees are tracked by size/mode only, so same-size replacements are not detected; add --accept-risk after review):"
                )
            );
            for i in dep_trees {
                eprintln!("  - {}", super::clean_text(&items[i].id));
            }
        }
        return 1;
    }
    let project = project_display(&sel, &display);
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    for &i in &selected {
        let it = &items[i];
        store.upsert(PinRecord {
            id: it.id.clone(),
            agent: it.agent,
            kind: it.kind,
            scope: it.scope,
            project: project_key(it, &project),
            path: display.show(&it.path),
            hash: it.hash.clone(),
            pinned_at: now.clone(),
            files: it.files.clone(),
            capabilities: Some(capability_strings(&a.capabilities[i])),
        });
    }
    if let Err(e) = pins::save(&dir, &store) {
        return fail(&e);
    }
    println!(
        "{}",
        tr!("已釘選 {} 個項目", "pinned {} items", selected.len())
    );
    0
}

#[derive(Serialize)]
struct PinsListing<'a> {
    schema: &'static str,
    pins: Vec<PinListed<'a>>,
}

/// One pin as listed: item hash, counts and timestamps only. Per-file
/// (and per-field) hashes stay in the store.
#[derive(Serialize)]
struct PinListed<'a> {
    id: &'a str,
    agent: super::Agent,
    kind: Kind,
    scope: Scope,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<&'a str>,
    path: &'a str,
    hash: &'a str,
    pinned_at: &'a str,
    /// Number of file (or field) records.
    files: usize,
    /// `null` when the pin belongs to another project (not checked).
    present: Option<bool>,
}

/// `vettalon toolchain pins`.
pub fn cmd_pins(sel: Selection, format: Format) -> i32 {
    if format == Format::Sarif {
        return fail("--format for pins must be text or json");
    }
    let store = match open_store(&sel).and_then(|dir| pins::load(&dir)) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let display = PathDisplay::new(&sel.home);
    let project = project_display(&sel, &display);
    let disc = discover(&sel, DEFAULT_MAX_FILE_BYTES, &display);
    let listed: Vec<PinListed<'_>> = store
        .pins
        .iter()
        .map(|pin| PinListed {
            id: &pin.id,
            agent: pin.agent,
            kind: pin.kind,
            scope: pin.scope,
            project: pin.project.as_deref(),
            path: &pin.path,
            hash: &pin.hash,
            pinned_at: &pin.pinned_at,
            files: pin.files.len(),
            present: pin_in_selection(pin, &sel, &project).then(|| {
                disc.items
                    .iter()
                    .any(|it| pin.matches(&it.id, project_key(it, &project).as_deref()))
            }),
        })
        .collect();
    let text = match format {
        Format::Json => {
            let doc = PinsListing {
                schema: "vettalon.toolchain-pins-list/1",
                pins: listed,
            };
            match serde_json::to_string_pretty(&doc) {
                Ok(s) => s + "\n",
                Err(e) => return fail(&e.to_string()),
            }
        }
        _ => render_pins(&listed),
    };
    print!("{text}");
    0
}

fn render_pins(listed: &[PinListed<'_>]) -> String {
    if listed.is_empty() {
        return tr!("沒有釘選的項目\n", "no pinned items\n");
    }
    let mut out = String::new();
    for l in listed {
        let present = match l.present {
            Some(true) => tr!("存在", "present"),
            Some(false) => tr!("找不到", "missing"),
            None => tr!("未檢查（其他專案）", "not checked (other project)"),
        };
        // Every field comes from the store on disk: clean all of them.
        out.push_str(&format!(
            "{}  {}  {}  {}  [{present}]\n",
            clean_text(l.id),
            clean_text(l.hash),
            clean_text(l.pinned_at),
            clean_text(l.path),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_on_parses_none_and_severities() {
        assert_eq!(parse_fail_on("none").unwrap(), None);
        assert_eq!(parse_fail_on("HIGH").unwrap(), Some(Severity::High));
        assert!(parse_fail_on("loud").is_err());
        assert!(Format::parse("xml").is_err());
    }

    // L10: every pin field is cleaned before text rendering.
    #[test]
    fn pin_listing_cleans_every_field() {
        let l = PinListed {
            id: "a\u{1b}[2Jb",
            agent: super::super::Agent::Claude,
            kind: Kind::Skill,
            scope: Scope::User,
            project: None,
            path: "~/x\u{7}\u{202e}",
            hash: "sha256:\u{1b}]0;t\u{7}",
            pinned_at: "2026\u{9b}",
            files: 0,
            present: Some(true),
        };
        let out = render_pins(&[l]);
        assert!(
            !out.chars()
                .any(|c| c != '\n' && super::super::is_unsafe_char(c)),
            "{out:?}"
        );
        assert!(out.contains("\\u{1b}"), "{out:?}");
    }

    #[test]
    fn delayed_mcp_findings_keep_priority_and_all_item_risks() {
        let mut collector = FindingCollector::new(4, 1, 1);
        let file = std::path::Path::new("settings.json");
        for (item, rule, severity) in [
            (0, "TC011", Severity::Medium),
            (1, "MC007", Severity::High),
            (2, "MC002", Severity::Critical),
            (3, "MC003", Severity::High),
        ] {
            collector.record(
                item,
                RawFinding::new(rule, severity, Some(file), None, "", ""),
            );
        }
        assert!(collector.retained.limited);
        assert_eq!(collector.clipped, HashSet::from([0, 1, 3]));
        assert!(collector.risks[0].requires_acceptance(false));
        assert!(collector.risks[1].requires_acceptance(false));
        assert!(collector.risks[2].requires_acceptance(false));
        assert!(collector.risks[3].requires_acceptance(false));
        assert_eq!(collector.highest, Some(Severity::Critical));
        let shown = collector.retained.into_ordered();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].1.rule, "MC002");
    }

    #[test]
    fn final_window_marks_only_items_that_lose_findings() {
        let item = |id: &str| ReportItem {
            id: id.into(),
            agent: super::super::Agent::Cursor,
            kind: Kind::Mcp,
            scope: Scope::Project,
            path: ".cursor/mcp.json".into(),
            hash: String::new(),
            pin: PinState::Unpinned,
            files: 1,
            complete: true,
            incomplete_reasons: vec![],
            capabilities: vec![],
        };
        let finding = |item: &str, file: &str, severity| ReportFinding {
            id: format!("MC004:{item}:1"),
            rule: "MC004".into(),
            severity,
            item: item.into(),
            file: Some(file.into()),
            line: None,
            message: String::new(),
            excerpt: String::new(),
            package: None,
        };
        let mut items = [item("older"), item("higher"), item("other-file")];
        let mut findings = vec![
            finding("older", "shared.json", Severity::Medium),
            finding("other-file", "another.json", Severity::Low),
            finding("higher", "shared.json", Severity::High),
        ];
        let mut incomplete = Vec::new();
        clip_report_findings(&mut items, &mut findings, &mut incomplete, 1, 2);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].item, "higher");
        assert_eq!(findings[1].item, "other-file");
        assert!(!items[0].complete);
        assert_eq!(items[0].incomplete_reasons, ["finding_limit_reached"]);
        assert!(items[1].complete && items[2].complete);
        assert_eq!(
            incomplete,
            ["older: finding_limit_reached", "finding_limit_reached"]
        );
    }

    #[test]
    fn inline_mcp_occurrences_are_only_materialized_inside_the_budget() {
        let entry = mcp::McpEntry::new(
            "fixture",
            serde_json::json!({
                "env": {
                    "PRIVATE_TOKEN_A":"fixture-token-a",
                    "PRIVATE_TOKEN_B":"fixture-token-b",
                    "PRIVATE_TOKEN_C":"fixture-token-c"
                }
            }),
        );
        let file = std::path::Path::new("mcp.json");
        let mut collector = FindingCollector::new(1, 1, 1);
        let mut materialized = 0;
        assert!(mcp::inline_secrets(&entry, file, None, |make| {
            collector.record_expected(0, Some(file), Severity::Medium, "MC004", || {
                materialized += 1;
                make()
            });
        }));
        assert_eq!(materialized, 1);
        assert!(collector.retained.limited);
    }

    #[test]
    fn incomplete_audits_exit_2_unless_allowed() {
        let report = ToolchainReport {
            schema: SCHEMA.into(),
            vettalon_version: "0".into(),
            rules_version: RULES_VERSION.into(),
            generated_at: "2026-11-08T00:00:00Z".into(),
            scope: ReportScope {
                agents: vec![],
                scopes: vec![],
                project: "~".into(),
            },
            online: false,
            private_packages: Default::default(),
            items: vec![],
            findings: vec![],
            capability_graph: None,
            highest_severity: None,
            summary: ReportSummary {
                items: 0,
                findings_by_severity: Default::default(),
                complete: false,
                incomplete_reasons: vec!["unreadable:~/x".into()],
            },
        };
        assert_eq!(report.exit_code(Some(Severity::High), false), 2);
        assert_eq!(report.exit_code(None, false), 2);
        assert_eq!(report.exit_code(Some(Severity::High), true), 0);
        let text = super::super::report::render_text(&report, Some(Severity::High), false);
        assert!(
            text.contains("Exit 2") || text.contains("結束碼 2"),
            "{text}"
        );
    }

    #[test]
    fn listed_caps_paths() {
        let paths: Vec<String> = (0..25).map(|i| format!("f{i:02}")).collect();
        let s = listed("modified", &paths).unwrap();
        assert!(s.contains("(+5 more)"));
        assert!(listed("added", &[]).is_none());
    }
}
