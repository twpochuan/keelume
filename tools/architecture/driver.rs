#![feature(rustc_private)]

extern crate rustc_ast;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_hir::{Expr, ExprKind, HirId, Item, ItemKind, Mod, Path};
use rustc_lint::{LateContext, LateLintPass, LintContext};
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::hygiene::{AstPass, ExpnKind};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::sync::{Arc, Mutex};

// A transport for compiler facts only. Every textual field is hex encoded;
// ownership, completeness, hashing and architecture policy belong to the runner.
type Output = Arc<Mutex<BufWriter<std::fs::File>>>;
fn emit(out: &Output, kind: &str, fields: &[String]) {
    let mut out = out.lock().unwrap();
    write!(out, "{kind}").unwrap();
    for value in fields {
        write!(out, "\t").unwrap();
        for byte in value.as_bytes() {
            write!(out, "{byte:02x}").unwrap();
        }
    }
    writeln!(out).unwrap();
    if kind.ends_with("FINISHED") {
        out.flush().unwrap();
    }
}

struct References {
    out: Output,
    nodes: BTreeSet<String>,
    edges: BTreeSet<(String, String, String, String, bool, bool)>,
    definitions: BTreeMap<String, Vec<String>>,
}
rustc_session::impl_lint_pass!(References => []);

fn identity(tcx: TyCtxt<'_>, id: DefId) -> String {
    // def_path_str is a pretty printer: an impl may be printed under its self
    // type rather than its lexical location. The compiler's disambiguated path
    // retains the true parent chain (and separate anonymous impl identities).
    format!(
        "{}{}",
        tcx.crate_name(id.krate),
        tcx.def_path(id).to_string_no_crate_verbose()
    )
}

// Nearest lexical module, including the crate root. In particular an impl's
// definition remains in its lexical module, not the module owning its self type.
fn module(tcx: TyCtxt<'_>, mut id: DefId) -> String {
    loop {
        if tcx.def_kind(id) == DefKind::Mod {
            return identity(tcx, id);
        }
        match tcx.opt_parent(id) {
            Some(parent) => id = parent,
            None => return identity(tcx, id),
        }
    }
}

impl References {
    fn definition(&mut self, cx: &LateContext<'_>, id: DefId) {
        assert!(id.is_local());
        // Definition provenance, not the reference expression's expansion or
        // a name/entry-point heuristic. Only this compiler AST pass qualifies.
        let origin = match cx.tcx.def_span(id).ctxt().outer_expn_data().kind {
            ExpnKind::Root => "root",
            ExpnKind::Macro(..) => "macro",
            ExpnKind::AstPass(AstPass::TestHarness) => {
                assert!(cx.sess().is_test_crate());
                "ast-pass-test-harness"
            }
            ExpnKind::AstPass(..) => "ast-pass-other",
            ExpnKind::Desugaring(..) => "desugaring",
        };
        let name = identity(cx.tcx, id);
        let fact = vec![
            id.index.as_u32().to_string(),
            name.clone(),
            module(cx.tcx, id),
            format!("{:?}", cx.tcx.def_kind(id)),
            origin.to_owned(),
        ];
        if let Some(previous) = self.definitions.insert(name, fact.clone()) {
            assert_eq!(previous, fact, "conflicting definition origin");
        }
    }

    fn concrete_instance<'tcx>(
        &mut self,
        cx: &LateContext<'tcx>,
        expr: &Expr<'tcx>,
        id: DefId,
        args: ty::GenericArgsRef<'tcx>,
    ) {
        // Preserve the declaration reference separately. Only the compiler can
        // resolve a concrete static implementation; generic/dyn dispatch may
        // legitimately have no instance in this typing environment.
        match ty::Instance::try_resolve(cx.tcx, cx.typing_env(), id, args) {
            Ok(Some(instance)) => self.reference(
                cx,
                expr.hir_id,
                instance.def_id(),
                expr.span.from_expansion(),
            ),
            Ok(None) => {}
            Err(_) => panic!("concrete instance resolution failed"),
        }
    }

    fn reference(&mut self, cx: &LateContext<'_>, hir: HirId, to: DefId, expanded: bool) {
        let from = hir.owner.def_id.to_def_id();
        self.definition(cx, from);
        if to.is_local() {
            self.definition(cx, to);
        }
        let from_module = module(cx.tcx, from);
        let to_module = module(cx.tcx, to);
        self.nodes.insert(from_module.clone());
        if to.is_local() {
            self.nodes.insert(to_module.clone());
        }
        self.edges.insert((
            from_module,
            to_module,
            identity(cx.tcx, from),
            identity(cx.tcx, to),
            expanded,
            to.is_local(),
        ));
    }
}

impl<'tcx> LateLintPass<'tcx> for References {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx Item<'tcx>) {
        self.definition(cx, item.owner_id.def_id.to_def_id());
        if let ItemKind::Use(path, _) = item.kind {
            for res in [&path.res.type_ns, &path.res.value_ns, &path.res.macro_ns]
                .into_iter()
                .flatten()
            {
                if let Some(to) = res.opt_def_id() {
                    self.reference(cx, item.hir_id(), to, path.span.from_expansion());
                }
            }
        }
    }
    fn check_mod(&mut self, cx: &LateContext<'tcx>, _: &'tcx Mod<'tcx>, id: HirId) {
        self.nodes
            .insert(module(cx.tcx, id.owner.def_id.to_def_id()));
    }
    fn check_path(&mut self, cx: &LateContext<'tcx>, path: &Path<'tcx>, id: HirId) {
        if let Some(to) = path.res.opt_def_id() {
            self.reference(cx, id, to, path.span.from_expansion());
        }
    }
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        if let ExprKind::Path(ref path) = expr.kind {
            if let Some(to) = cx.qpath_res(path, expr.hir_id).opt_def_id() {
                self.reference(cx, expr.hir_id, to, expr.span.from_expansion());
            }
        }
        if let ExprKind::MethodCall(..) = expr.kind {
            if let Some(to) = cx.typeck_results().type_dependent_def_id(expr.hir_id) {
                self.reference(cx, expr.hir_id, to, expr.span.from_expansion());
                self.concrete_instance(cx, expr, to, cx.typeck_results().node_args(expr.hir_id));
            }
        }
        // FnDef also covers qualified calls and function items stored in a
        // local before invocation. This is not a function-pointer resolver.
        if let ty::FnDef(id, args) = cx.typeck_results().expr_ty(expr).kind() {
            self.concrete_instance(cx, expr, *id, args);
        }
        if let ExprKind::Field(base, _) = expr.kind {
            if let ty::Adt(def, _) = cx
                .typeck_results()
                .expr_ty_adjusted(base)
                .peel_refs()
                .kind()
            {
                let field =
                    &def.non_enum_variant().fields[cx.typeck_results().field_index(expr.hir_id)];
                self.reference(cx, expr.hir_id, field.did, expr.span.from_expansion());
            }
        }
    }
    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        emit(&self.out, "ORIGIN_SCHEMA", &["1".to_owned()]);
        emit(
            &self.out,
            "DEFINITION_COUNT",
            &[self.definitions.len().to_string()],
        );
        emit(&self.out, "EDGE_COUNT", &[self.edges.len().to_string()]);
        for fact in self.definitions.values() {
            emit(&self.out, "DEFINITION", fact);
        }
        let cfg: BTreeSet<_> = cx
            .sess()
            .config
            .iter()
            .map(|(key, value)| (key.to_string(), value.map(|v| v.to_string())))
            .collect();
        emit(&self.out, "CFG_COUNT", &[cfg.len().to_string()]);
        for (key, value) in cfg {
            emit(
                &self.out,
                "CFG",
                &[
                    key,
                    value.clone().unwrap_or_default(),
                    value.is_some().to_string(),
                ],
            );
        }
        emit(
            &self.out,
            "CONFIG",
            &[
                cx.sess().opts.debug_assertions.to_string(),
                cx.sess().is_test_crate().to_string(),
                cx.sess().opts.target_triple.to_string(),
            ],
        );
        for node in &self.nodes {
            emit(&self.out, "NODE", &[node.clone()]);
        }
        for (from, to, source, target, expanded, local) in &self.edges {
            emit(
                &self.out,
                "EDGE",
                &[
                    from.clone(),
                    to.clone(),
                    source.clone(),
                    target.clone(),
                    expanded.to_string(),
                    local.to_string(),
                ],
            );
        }
        for file in cx
            .sess()
            .source_map()
            .files()
            .iter()
            .filter(|f| !f.is_imported())
        {
            if let rustc_span::FileName::Real(name) = &file.name {
                if let Some(path) = name.local_path() {
                    let bytes = std::fs::read(path).expect("loaded source disappeared");
                    assert_eq!(
                        rustc_span::SourceFileHash::new_in_memory(file.src_hash.kind, &bytes),
                        file.src_hash,
                        "loaded source changed after compiler read"
                    );
                    let sha = rustc_span::SourceFileHash::new_in_memory(
                        rustc_span::SourceFileHashAlgorithm::Sha256,
                        &bytes,
                    );
                    emit(
                        &self.out,
                        "SOURCE",
                        &[
                            path.to_string_lossy().into_owned(),
                            file.src_hash.to_string(),
                            sha.to_string(),
                        ],
                    );
                }
            }
        }
        for file in cx.sess().file_depinfo.lock().iter() {
            let bytes = std::fs::read(file.as_str()).expect("included input disappeared");
            let sha = rustc_span::SourceFileHash::new_in_memory(
                rustc_span::SourceFileHashAlgorithm::Sha256,
                &bytes,
            );
            emit(&self.out, "INPUT", &[file.to_string(), sha.to_string()]);
        }
        for (key, value) in cx.sess().env_depinfo.lock().iter() {
            // These are exact compiler-observed env!/option_env! values. The
            // runner replaces values by hashes in the durable public report.
            emit(
                &self.out,
                "ENV_INPUT",
                &[
                    key.to_string(),
                    value.map(|v| v.to_string()).unwrap_or_default(),
                    value.is_some().to_string(),
                ],
            );
        }
        emit(&self.out, "LATE_PASS_FINISHED", &[]);
    }
}

struct Hooks {
    out: Output,
}
impl rustc_driver::Callbacks for Hooks {
    fn after_crate_root_parsing(
        &mut self,
        compiler: &rustc_interface::interface::Compiler,
        _: &mut rustc_ast::Crate,
    ) -> rustc_driver::Compilation {
        // Register before rustc emits dep-info, not in the later lint pass.
        // Cargo can then invalidate this frontend on a fresh nonce without
        // changing the Rust cfg or the workspace artifact namespace.
        let nonce = std::env::var("KEELUME_ARCH_RUN").unwrap();
        compiler.sess.env_depinfo.lock().insert((
            rustc_span::Symbol::intern("KEELUME_ARCH_RUN"),
            Some(rustc_span::Symbol::intern(&nonce)),
        ));
        rustc_driver::Compilation::Continue
    }
    fn config(&mut self, config: &mut rustc_interface::interface::Config) {
        let out = self.out.clone();
        config.register_lints = Some(Box::new(move |_, store| {
            let out = out.clone();
            store.register_late_pass(move |_| {
                Box::new(References {
                    out: out.clone(),
                    nodes: BTreeSet::new(),
                    edges: BTreeSet::new(),
                    definitions: BTreeMap::new(),
                })
            });
        }));
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let wrapper = args
        .get(1)
        .is_some_and(|a| !a.starts_with('-') && !a.ends_with(".rs"));
    let compiler = if wrapper {
        args.remove(1)
    } else {
        String::new()
    };
    if !args.iter().any(|a| a.ends_with(".rs")) || !args.iter().any(|a| a == "--crate-name") {
        if compiler.is_empty() {
            eprintln!("architecture driver requires a compiler input");
            std::process::exit(1);
        }
        let status = std::process::Command::new(compiler)
            .args(&args[1..])
            .status()
            .unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    if std::env::var_os("RUSTC_BOOTSTRAP").is_some() {
        eprintln!("architecture incomplete: product compile inherited RUSTC_BOOTSTRAP");
        std::process::exit(1);
    }
    let directory = std::env::var("KEELUME_ARCH_OUTPUT").expect("KEELUME_ARCH_OUTPUT is required");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("{directory}/{}.facts", std::process::id()))
        .unwrap();
    let out = Arc::new(Mutex::new(BufWriter::new(file)));
    emit(
        &out,
        "RUN",
        &[
            std::env::var("KEELUME_ARCH_RUN").unwrap(),
            std::env::var("KEELUME_ARCH_SOURCE").unwrap(),
            std::env::var("KEELUME_ARCH_RULES").unwrap(),
        ],
    );
    emit(
        &out,
        "CWD",
        &[std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned()],
    );
    emit(&out, "ARGS", &args);
    for key in [
        "CARGO_PKG_NAME",
        "CARGO_PKG_VERSION",
        "CARGO_MANIFEST_DIR",
        "CARGO_MANIFEST_PATH",
        "CARGO_CRATE_NAME",
        "CARGO_BIN_NAME",
        "PROFILE",
        "OPT_LEVEL",
        "DEBUG",
    ] {
        if let Ok(value) = std::env::var(key) {
            emit(&out, "CARGO_ENV", &[key.to_owned(), value]);
        }
    }
    rustc_driver::run_compiler(&args, &mut Hooks { out: out.clone() });
    emit(&out, "COMPILER_FINISHED", &[]);
}
