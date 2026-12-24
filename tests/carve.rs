//! `--carve` through the binary: what `main` decides about its arguments,
//! its report and its exit status (`ADR-0036`). The images hold no
//! filesystem, so nothing but carving can find anything in them.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

#[path = "support/jpeg.rs"]
mod jpeg;

use jpeg::{Spec, encode};
use taphonomy::hash::hash_reader;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .args(args)
        .output()
        .expect("running the binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A directory of this test's own, under the build's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("carve-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("out")).expect("creating the scratch directory");
    dir
}

/// An image with no table: photos at sectors 8 and 40, the second cut short.
fn card(name: &str) -> (PathBuf, PathBuf, Vec<u8>) {
    let photo = encode(&Spec::default());
    let mut image = vec![0; 64 * 512];
    image[8 * 512..][..photo.len()].copy_from_slice(&photo);
    let half = photo.len() / 2;
    image[40 * 512..][..half].copy_from_slice(&photo[..half]);
    let dir = scratch(name);
    let path = dir.join("card.img");
    fs::write(&path, image).expect("writing the image");
    (path, dir.join("out"), photo)
}

#[test]
fn a_card_with_no_filesystem_gives_its_photos() {
    let (image, out, photo) = card("card");
    let image = image.to_str().expect("utf-8");
    let out_arg = out.to_str().expect("utf-8");
    let digest = hash_reader(&mut photo.as_slice()).expect("hashing").digest;
    let reference = digest.to_string();

    let output = run(&[
        image,
        "--carve",
        "--output",
        out_arg,
        "--reference-digest",
        &reference,
    ]);
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    for line in [
        "jpeg at 4096   RECONSTRUCTED, parses as a whole JPEG, 33x40,",
        "matches what was read",
        &format!("reference sha256 {reference} MATCHES"),
        "jpeg at 20480   NOT WHOLE: ",
        "carving      complete\n",
        "JPEG headers found         2\n",
        "not whole                  1\n",
        "A whole JPEG parses from start to end.",
        "coverage     none\n",
        "artifacts    1 RECONSTRUCTED\n",
        "compared     1 matched, 0 differed\n",
        "A match establishes",
    ] {
        assert!(text.contains(line), "{line:?} not in:\n{text}");
    }
    assert!(!text.contains("No content read"), "{text}");
    assert!(!text.contains("NOT WRITTEN"), "{text}");
    let written = out.join("carve-00000000000000004096.jpg");
    assert_eq!(fs::read(written).expect("written"), photo);
    assert_eq!(fs::read_dir(&out).expect("dir").count(), 1);

    // An existing file is kept, and said so.
    let again = stdout(&run(&[image, "--carve", "--output", out_arg]));
    assert!(again.contains("NOT WRITTEN: "), "{again}");
    assert!(again.contains("artifacts not written      1\n"), "{again}");
}

#[test]
fn without_carve_the_card_is_as_it_was() {
    let (image, out, _) = card("plain");
    let image = image.to_str().expect("utf-8");

    let output = run(&[image]);
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(3), "{text}");
    assert!(!text.contains("carving"), "{text}");
    assert!(!text.contains("artifacts"), "{text}");

    for args in [
        vec![image, "--output", out.to_str().expect("utf-8")],
        vec![image, "--reference-digest", &"0".repeat(64)],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}

/// Without `--output` nothing is written, and the digest is still given.
#[test]
fn carve_alone_reports_and_writes_nothing() {
    let (image, out, _) = card("alone");
    let output = run(&[image.to_str().expect("utf-8"), "--carve"]);
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("recovered sha256 "), "{text}");
    assert!(!text.contains("written "), "{text}");
    assert_eq!(fs::read_dir(out).expect("dir").count(), 0);
}
