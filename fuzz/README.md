# Fuzz targets

Four targets, the first two from EXP-0012 (`docs/development/EXPERIMENTS.md`),
the third from `ADR-0033` and the fourth from `ADR-0036`. Nothing
here is part of the release binary; this directory has its own
`[workspace]` and `Cargo.lock`, so the crate's `Cargo.lock` and
`cargo test --workspace` never see it.

- `analyse_image`: runs `analysis::run` over a sparse image built from the
  input, with no output. FAT32 and exFAT volumes inside an MBR.
- `exfat_reader`: drives the exFAT reader directly (live tree, bitmap
  check, claims) over each partition and over the whole image as one
  volume.
- `ntfs_mft`: drives the NTFS boot sector, `$MFT` open with its further
  pieces (`ADR-0041`), the listing (`ADR-0034`, `ADR-0035`, `ADR-0042`) with
  the recovery of its deleted streams (`ADR-0037`, `ADR-0040`), and up to 128 records,
  their attributes and the run list of each non-resident one, over each
  partition and over the whole image as one volume; the decompressor also
  runs on the input as it is. Its mutator also rewrites the end-of-sector
  words of every `FILE` record (`reseal_ntfs_records`), so a mutated record
  reaches the checks after its fixups.
- `jpeg`: checks the input as it is for a whole JPEG: the marker walk, the
  Huffman tables and the scan decoder.

The input format and the checksum-resealing mutator are in
`fuzz_targets/sparse.rs`. GPT has no target of its own; `analyse_image`
reaches it from its seeds. Not covered: the sector search and second read of
`src/carve.rs`, and the CLI's rendering in `src/main.rs`. FAT12 and FAT16
volumes are reached by `analyse_image` through its seeds (`ADR-0028`).

## Seeds

    scripts/fuzz-seeds.sh fixtures/partition SEEDS [MADE [NTFS]]

`NTFS`, a directory of NTFS volumes (`*.img`, `*.dd`), adds one seed for each,
`NAME.ntfs.seed`: the volume's boot sector (and the MBR before it) and the
first 248 sectors of its `$MFT`, because a whole volume is over the input
limit. A volume whose `$MFT` lies past the 262,144 sectors a fuzz image holds
is named and left out, with the reason. CI gives it a directory holding the
fixture `ntfs-mbr.img`.

One seed for each fixture except `ntfs-mbr.img`, seeded as above, and four
whose seed is over the 131,072-byte input limit: the two
`fat32-fragmented-*` (about 66 MB each), `fat12-boundary.img` (about 4 MB)
and `fat16-root-full.img` (135,197 bytes). `MADE`, the six volumes written
by `scripts/experiments/exp-0011-claims-images.sh`, adds each bare and
wrapped in an MBR (`scripts/experiments/mbr-wrap-sparse.py`), since the analysis reads a
volume only inside a partition table. `SEEDS` must not exist. The script
also makes two whole JPEGs, `*.jpg.seed`, for the `jpeg` target.

## Replay (what CI runs)

    cargo build --release --locked --manifest-path fuzz/Cargo.toml \
        --config profile.release.debug-assertions=true \
        --config profile.release.overflow-checks=true
    for t in analyse_image exfat_reader ntfs_mft jpeg; do
        fuzz/target/release/$t SEEDS/*.seed fuzz/regressions/*.seed
    done

Plain cargo, no nightly. Pass every input as its own file: given a
directory with `-runs=0` and no `-max_len`, libFuzzer cuts each input to
4 bytes and passes without testing anything. Any crash exits non-zero.

## A campaign (local only; CI runs none)

    cargo install --locked cargo-fuzz        # version 0.13.2 was used
    cargo fuzz run -s none analyse_image SEEDS -- -max_len=131072 \
        -rss_limit_mb=700 -malloc_limit_mb=700

`-s none` builds with the pinned stable toolchain, no sanitizer. Run
`exfat_reader` the same way. Keep a crash input that is fixed in
`regressions/`, named for the target and the refusal it reaches.
