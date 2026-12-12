//! Check the published JSON contract against the report crate's forensic test corpus.

mod common;
#[path = "../../../formats/sutram-fat/tests/common/mod.rs"]
mod fat_img;
mod schema_support;

use std::sync::Arc;

use common::{stub_entry, StubFs, StubItem};
use schema_support::{assert_valid, closed_validator, schema};
use serde_json::{json, Value};
use sutram_fs::{
    EntryKind, FsEntryStatus, FsParser, MagicType, MagicVerdict, RecoveryState, Severity,
};
use sutram_report::{generate, ReportOptions};

const STABLE_FIELDS_JSON: &str =
    include_str!("../../../../docs/schemas/report.v1.stable-fields.json");

fn render(image: Vec<u8>, opts: &ReportOptions) -> Value {
    let fs = sutram_fat::FatParser
        .mount(Arc::new(image))
        .expect("mount synthetic FAT");
    let report = generate(fs.as_ref(), opts);
    assert!(report.census.files > 0, "FAT fixture must contain files");
    serde_json::from_str(&report.to_json()).expect("parse report JSON")
}

#[test]
fn populated_and_empty_sections_and_nullable_values_validate() {
    let validator = closed_validator(schema());
    let populated = render(common::image_a(), &ReportOptions::default());
    assert_valid(&validator, "FAT12 populated sections", &populated);
    for pointer in [
        "/deleted/rows",
        "/magic_mismatches",
        "/magic_mismatches/0/reasons",
        "/anomalies",
        "/files",
    ] {
        assert!(
            populated
                .pointer(pointer)
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()),
            "FAT12: expected a populated {pointer}"
        );
    }
    let hello = populated["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["path"] == "/HELLO.TXT")
        .expect("FAT12 hello file");
    assert!(hello["sha256"].is_string());
    assert!(hello["allocated_ranges"][0].is_array());
    assert!(hello["modified_ns"].is_null());

    let no_hashes = render(
        common::image_a(),
        &ReportOptions {
            hash_files: false,
            ..Default::default()
        },
    );
    assert_valid(&validator, "FAT12 without hashes", &no_hashes);
    assert!(no_hashes["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|file| file["sha256"].is_null()));

    let no_details = render(
        fat_img::build_fat16(),
        &ReportOptions {
            include_file_details: false,
            ..Default::default()
        },
    );
    assert_valid(&validator, "FAT16 without details", &no_details);
    assert_eq!(no_details["files"], json!([]));
    assert_eq!(no_details["deleted"]["rows"], json!([]));
    assert_eq!(no_details["magic_mismatches"], json!([]));
    assert_eq!(no_details["anomalies"], json!([]));
}

#[test]
fn deleted_fat_name_evidence_validates_without_new_schema_fields() {
    let mut image = fat_img::build_fat12();
    let root = 5 * fat_img::BPS;
    let alias = b"DELETED TXT";
    let name = "abcdefghijklm";
    let units: Vec<_> = name.encode_utf16().collect();
    fat_img::lfn(
        &mut image,
        root,
        1,
        0,
        fat_img::lfn_checksum(alias),
        &units,
        true,
    );
    fat_img::dirent(
        &mut image,
        root,
        2,
        alias,
        fat_img::ATTR_ARCHIVE,
        0,
        0,
        true,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    let report = render(image, &ReportOptions::default());
    assert_valid(
        &closed_validator(schema()),
        "FAT12 deleted LFN evidence",
        &report,
    );
    let path = format!("/{name}");
    let file = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["path"] == path)
        .expect("deleted file uses its recovered name");
    for flag in ["lfn_partial", "lfn_first_byte_inferred", "lfn_no_terminator"] {
        assert_eq!(file["meta"][flag], "true");
        assert!(report["anomalies"].as_array().unwrap().iter().any(|row| {
            row["path"] == path && row["detail"].as_str().unwrap().starts_with(flag)
        }));
    }
}

#[test]
fn emitted_enum_labels_validate() {
    let mut fs = StubFs::new();
    for (id, kind, name) in [
        (0, EntryKind::Symlink, "/link"),
        (1, EntryKind::Other, "/other"),
    ] {
        fs.push(stub_entry(id, name, kind, 0));
    }
    for (id, recovery) in [
        RecoveryState::Intact,
        RecoveryState::PartiallyOverwritten {
            recovered_bytes: 5,
            total_bytes: 10,
        },
        RecoveryState::Unrecoverable,
        RecoveryState::Unknown,
    ]
    .into_iter()
    .enumerate()
    {
        let mut entry = stub_entry(
            2 + id as u64,
            &format!("/deleted_{id}"),
            EntryKind::File,
            10,
        );
        entry.status = FsEntryStatus::Deleted { recovery };
        if let Some(severity) = [Severity::Info, Severity::Suspicious, Severity::High].get(id) {
            entry.magic = Some(MagicVerdict {
                declared: Some(MagicType::Pdf),
                detected: Some(MagicType::Pe),
                mismatch: true,
                severity: *severity,
                reasons: vec!["content disagrees with extension".into()],
            });
        }
        if id == 0 {
            entry.meta.insert("orphan".into(), "true".into());
            entry.meta.insert("beyond_eod".into(), "true".into());
        }
        fs.push(entry);
    }
    fs.items
        .push(StubItem::Error("synthetic walk error".into()));
    let report = generate(&fs, &ReportOptions::default());
    let value: Value = serde_json::from_str(&report.to_json()).expect("parse stub report");
    assert_eq!(report.deleted.rows.len(), 4);
    assert_eq!(report.magic_mismatches.len(), 3);
    assert_eq!(report.anomalies.len(), 3);
    assert_valid(
        &closed_validator(schema()),
        "stub report with enum labels",
        &value,
    );
}

#[test]
fn closed_schema_rejects_undocumented_fields_but_preserves_metadata() {
    let schema = schema();
    let public = jsonschema::validator_for(&schema).expect("compile public report v1 schema");
    let closed = closed_validator(schema);
    let mut value = render(common::image_a(), &ReportOptions::default());
    value["volume"]["meta"]["new_parser_meta"] = json!("value");
    value["files"][0]["meta"]["new_entry_meta"] = json!("value");
    assert_valid(&closed, "extra parser metadata", &value);
    value["files"][0]["extra_field"] = json!("value");
    assert_valid(&public, "additive change accepted by consumers", &value);
    assert!(
        !closed.is_valid(&value),
        "undocumented fields must fail producer validation"
    );
}

fn check_stable_fields(schema: &Value) -> Result<(), String> {
    // Independent, append-only baseline of the properties promised to v1 consumers.
    // Keys are JSON pointers to the parent object definition in the schema.
    let baseline: Value = serde_json::from_str(STABLE_FIELDS_JSON).expect("parse v1 stable fields");
    for (parent, fields) in baseline["required_fields"]
        .as_object()
        .expect("baseline groups")
    {
        let object = schema
            .pointer(parent)
            .ok_or_else(|| format!("missing v1 object at {parent}"))?;
        for (field, expected_type) in fields.as_object().expect("stable field types") {
            let path = format!("{parent}/properties/{field}");
            if !object["required"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == field))
            {
                return Err(format!("v1 field is no longer required: {path}"));
            }
            let property = &object["properties"][field];
            if &property["type"] != expected_type {
                return Err(format!(
                    "v1 field type changed: {path}; expected {expected_type}, got {}",
                    property["type"]
                ));
            }
            if property["description"]
                .as_str()
                .is_none_or(|description| description.trim().is_empty())
            {
                return Err(format!("v1 field has no description: {path}"));
            }
        }
    }
    // The outer array/object types alone do not protect their contents.
    for (path, expected) in baseline["value_shapes"]
        .as_object()
        .expect("baseline value shapes")
    {
        if schema.pointer(path) != Some(expected) {
            return Err(format!(
                "v1 field value shape changed: {path}; expected {expected}"
            ));
        }
    }
    Ok(())
}

#[test]
fn v1_schema_keeps_stable_fields_and_types() {
    check_stable_fields(&schema()).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn v1_stable_fields_detect_coordinated_removal() {
    let mut modified_schema = schema();
    let mut modified_report = render(common::image_a(), &ReportOptions::default());
    assert_eq!(modified_report["schema_version"], "1.0.0");

    let file_item = &mut modified_schema["properties"]["files"]["items"];
    assert!(file_item["properties"]
        .as_object_mut()
        .unwrap()
        .remove("disk_offset")
        .is_some());
    file_item["required"]
        .as_array_mut()
        .unwrap()
        .retain(|name| name != "disk_offset");
    for file in modified_report["files"].as_array_mut().unwrap() {
        assert!(file
            .as_object_mut()
            .unwrap()
            .remove("disk_offset")
            .is_some());
    }

    // Ordinary validation misses this regression when both producer and schema change.
    let validator = jsonschema::validator_for(&modified_schema).expect("compile weakened schema");
    assert_valid(&validator, "FAT12 with field removed", &modified_report);
    assert_eq!(
        check_stable_fields(&modified_schema).unwrap_err(),
        "v1 field is no longer required: /properties/files/items/properties/disk_offset"
    );
}

#[test]
fn v1_stable_field_shapes_detect_coordinated_extent_type_change() {
    const OFFSET_TYPE: &str =
        "/properties/files/items/properties/allocated_ranges/items/prefixItems/0/type";
    let mut modified_schema = schema();
    *modified_schema
        .pointer_mut(OFFSET_TYPE)
        .expect("v1 offset type") = json!("string");
    let mut modified_report = render(common::image_a(), &ReportOptions::default());
    for file in modified_report["files"].as_array_mut().unwrap() {
        for extent in file["allocated_ranges"].as_array_mut().unwrap() {
            let offset = extent[0].as_u64().expect("numeric extent offset");
            extent[0] = json!(offset.to_string());
        }
    }
    let validator = jsonschema::validator_for(&modified_schema).expect("compile weakened schema");
    assert_valid(&validator, "FAT12 with string offsets", &modified_report);
    assert_eq!(
        check_stable_fields(&modified_schema).unwrap_err(),
        format!("v1 field value shape changed: {OFFSET_TYPE}; expected \"integer\"")
    );
}

#[test]
fn v1_schema_rejects_invalid_extent_tuples() {
    let validator = closed_validator(schema());
    let mut report = render(common::image_a(), &ReportOptions::default());
    let file = report["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|file| file["path"] == "/HELLO.TXT")
        .expect("FAT12 hello file");
    file["allocated_ranges"] = json!([[0, 12, 42]]);
    assert!(
        !validator.is_valid(&report),
        "extents must have exactly two elements"
    );
}
