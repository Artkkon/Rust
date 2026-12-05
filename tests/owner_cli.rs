use std::process::Command;

#[test]
fn verify_descriptor_checks_the_supplied_fingerprint() {
    let path = std::env::temp_dir().join(format!("dh-owner-cli-{:032x}", rand::random::<u128>()));
    let bytes = hex::decode(include_str!("fixtures/dhti-v2.hex").trim()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dh-owner"))
            .arg("verify-descriptor")
            .arg(&path)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    assert!(run(&["--expect-fingerprint", "2353934CE7D0BD324C744BF846B369F4"]).status.success());
    for invalid in ["2353934ce7d0bd324c744bf846b369f5", "00", "xx"] {
        let output = run(&["--expect-fingerprint", invalid]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(!run(&["--expect-fingerprint"]).status.success());
    std::fs::remove_file(path).unwrap();
}
