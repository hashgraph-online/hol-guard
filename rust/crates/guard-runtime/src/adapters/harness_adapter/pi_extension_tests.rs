use super::*;

#[test]
fn windows_hook_bootstrap_is_only_rendered_for_the_previous_extension() {
    let mut ctx = Ctx::parse(Some(&json!({
        "home": "C:\\example\\home",
        "guard_home": "C:\\example\\guard",
        "user_home": "C:\\example\\home",
        "caller": {
            "executable": "C:\\example\\python.exe",
            "package_root": "C:\\example\\site-packages",
            "frozen": false,
            "windows_base_prefix": "C:\\example",
        },
    })))
    .unwrap();
    ctx.windows = true;
    let runtime = json!({
        "installing_cli": [],
        "windows": {"sink_command": [], "request_root": "C:\\example\\requests"},
    });
    let runtime = Runtime(runtime.as_object().unwrap());
    let settings = Path::new("C:\\example\\settings.json");
    for harness in ["omp", "pi"] {
        let active = render_source(&ctx, &runtime, "active", harness, harness, settings).unwrap();
        assert!(!active.contains("bounded_cli_hook_bridge"));
        assert!(active.contains("recover_guard_daemon_after_hook_failure"));
        assert!(active.contains("GUARD_CLI_WRAPPER_ACCEPTS_JSON_ARGS = true"));
        let previous =
            render_source(&ctx, &runtime, "previous", harness, harness, settings).unwrap();
        assert!(previous.contains("cli.runtime_forward import run_stored_command"));
        assert!(previous.contains("recover_guard_daemon_after_hook_failure"));
        assert!(previous.contains("GUARD_CLI_WRAPPER_ACCEPTS_JSON_ARGS = true"));
    }
}

#[test]
fn previous_combined_windows_extension_matches_released_launcher_bytes() {
    let mut ctx = Ctx::parse(Some(&json!({
        "home": "C:\\example\\home",
        "guard_home": "C:\\example\\guard",
        "user_home": "C:\\example\\home",
        "caller": {
            "executable": "C:\\example\\python.exe",
            "package_root": "C:\\example\\site-packages",
            "frozen": false,
            "windows_base_prefix": "C:\\example",
        },
    })))
    .unwrap();
    ctx.windows = true;
    let runtime = json!({
        "installing_cli": [],
        "windows": {"sink_command": [], "request_root": "C:\\example\\requests"},
    });
    let runtime = Runtime(runtime.as_object().unwrap());
    let settings = Path::new("C:\\example\\settings.json");

    // The exact previous Windows launcher in both v3.62.0 and v3.63.0.
    // Keep the literal independently of the current bootstrap implementation.
    let launched = format!(
        "import json,os,sys;sys.path.insert(0,{root});\
         from codex_plugin_scanner.guard.codex_hook_windows_job import assign_current_process_to_windows_hook_job;\
         _windows_job=assign_current_process_to_windows_hook_job() if os.name=='nt' else None;\
         sys.stderr.write('HOL_GUARD_WINDOWS_JOB_CONTAINED\\n') if _windows_job is not None else None;\
         sys.stderr.flush() if _windows_job is not None else None;from pathlib import Path;\
         from codex_plugin_scanner.guard.bounded_cli_hook_bridge import main_from_argv;\
         argv=json.loads(sys.argv[1]);config={{'python_executable':sys.executable,\
         'package_root':{root},'guard_home':{home},\
         'cli_args':argv,'harness':{harness},'timeout_seconds':0.75}};\
         raise SystemExit(main_from_argv([json.dumps(config)]))",
        root = py_repr_str(caller::package_root(&ctx).unwrap()),
        home = py_repr_str(&path_text(&ctx.guard_home)),
        harness = py_repr_str("pi"),
    );
    let mut request = render_request(
        &ctx,
        &runtime,
        "previous",
        "pi",
        "Pi",
        settings,
        LauncherFormat::HistoricHolder,
    )
    .unwrap();
    request["cli_args"] = json!(["-I", "-c", launched]);
    let released = render(&request).unwrap();
    assert!(matches_combined(&ctx, &runtime, "previous", settings, &released).unwrap());
    assert!(!matches_combined(
        &ctx,
        &runtime,
        "previous",
        settings,
        &format!("{released} ")
    )
    .unwrap());
    assert!(!matches_combined(&ctx, &runtime, "active", settings, &released).unwrap());

    // Existing current and hybrid-holder recognition remain exact.
    let current = render_source(&ctx, &runtime, "previous", "pi", "Pi", settings).unwrap();
    assert!(matches_combined(&ctx, &runtime, "previous", settings, &current).unwrap());
    let hybrid = render_request(
        &ctx,
        &runtime,
        "previous",
        "pi",
        "Pi",
        settings,
        LauncherFormat::HistoricHolder,
    )
    .unwrap();
    let hybrid = render(&hybrid).unwrap();
    assert!(matches_combined(&ctx, &runtime, "previous", settings, &hybrid).unwrap());
}
