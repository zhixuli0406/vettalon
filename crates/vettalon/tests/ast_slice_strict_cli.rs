use std::process::Command;

#[test]
fn strict_quick_scan_requires_the_builtin_static_engine_to_complete() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(&bin).unwrap();

    for (case, filename, source, valid) in [
        ("ts-clean", "probe.ts", "const n: number = 1;\n", true),
        ("ts-invalid", "probe.ts", "const n: = ;\n", false),
        ("py-clean", "probe.py", "n = 1\n", true),
        ("py-invalid", "probe.py", "open(\n", false),
        ("pyi-stub", "probe.pyi", "open(\n", true),
    ] {
        let root = temp.path().join(case);
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join(filename), source).unwrap();

        let mut variants: Vec<(&[&str], i32)> =
            vec![(&["--ast-slice-strict"], if valid { 0 } else { 2 })];
        if !valid {
            variants.extend([
                (&["--ast-slice-strict", "--allow-incomplete"][..], 0),
                (&["--ast-slice"][..], 0),
                (&[][..], 0),
            ]);
        }
        for (extra, expected) in variants {
            let output = Command::new(env!("CARGO_BIN_EXE_vettalon"))
                .env("VETTALON_HOME", &home)
                .env("PATH", &bin)
                .env("VETTALON_SCAN_PATH_ONLY", "1")
                .args(["--lang", "en", "scan"])
                .arg(&root)
                .args(["--profile", "quick"])
                .args(extra)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                output.status.code(),
                Some(expected),
                "{case} {extra:?}\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                stdout.contains("AST strict decision: incomplete"),
                expected == 2
            );
        }
    }
}
