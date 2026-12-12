use super::{fixture, signed, unsigned, Pins};
use std::{
    fs,
    process::{Command, Output},
};

fn pins_text(p: &Pins<'_>) -> String {
    let mut text = format!("chain={}\n", std::str::from_utf8(p.chain).unwrap());
    for (name, value) in [
        ("group", p.group),
        ("slot", p.slot),
        ("owner", p.owner),
        ("current", p.current),
        ("next", p.next),
        ("cancel", p.cancel),
    ] {
        let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
        text.push_str(&format!("{name}={hex}\n"));
    }
    text
}

fn invoke(pins: &str, bytes: &[u8], extra: bool) -> Output {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("pins.txt"), pins).unwrap();
    fs::write(dir.path().join("tx.dhax"), bytes).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rust"));
    command
        .current_dir(dir.path())
        .args(["demo-dhax-verify", "pins.txt", "tx.dhax"]);
    if extra {
        command.arg("unexpected");
    }
    let output = command.output().unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    assert_eq!(fs::read(dir.path().join("tx.dhax")).unwrap(), bytes);
    assert_eq!(
        fs::read_to_string(dir.path().join("pins.txt")).unwrap(),
        pins
    );
    output
}

fn rejected(out: Output) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(matches!(
        std::str::from_utf8(&out.stderr).unwrap().trim(),
        "DHAX verification failed"
            | "invalid DHAX public pins"
            | "DHAX input unavailable or outside size limit"
            | "demo-dhax-verify <trusted-public-pins.txt> <transaction.dhax>"
    ));
}

#[test]
fn dhax_cli_both_actions_are_read_only() {
    let p = fixture();
    for replace in [false, true] {
        let out = invoke(
            &pins_text(&p).replace('\n', "\r\n"),
            &signed(unsigned(&p, replace)),
            false,
        );
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        assert_eq!(std::str::from_utf8(&out.stdout).unwrap().trim(),
          "DHAX v1 lab signatures verified against supplied pins. State and finality unchecked. No activation.");
    }
}

#[test]
fn dhax_cli_rejects_wrong_pins_and_bad_signatures() {
    let mut p = fixture();
    let mut bytes = signed(unsigned(&p, true));
    let trusted = pins_text(&p);
    p.slot = [19; 32];
    rejected(invoke(&pins_text(&p), &bytes, false));
    p = fixture();
    p.next = super::public(17);
    rejected(invoke(&pins_text(&p), &bytes, false));
    *bytes.last_mut().unwrap() ^= 1;
    rejected(invoke(&trusted, &bytes, false));
}

#[test]
fn dhax_cli_rejects_extra_fields_and_overlong_inputs() {
    let p = fixture();
    let tx = signed(unsigned(&p, false));
    let pins = pins_text(&p);
    rejected(invoke(&pins, &tx, true));
    rejected(invoke(&format!("{pins}chain=dh-lab\n"), &tx, false));
    rejected(invoke(&pins.replace("owner=", "current="), &tx, false));
    rejected(invoke(&"a".repeat(513), &tx, false));
    rejected(invoke(&pins, &[0; super::wire::MAX_BYTES + 1], false));
    rejected(invoke(&pins, &tx[..tx.len() - 1], false));
}

#[path = "preview.rs"]
mod preview;

#[path = "checkpoint.rs"]
mod checkpoint;
