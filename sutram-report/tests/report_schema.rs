//! Check the published JSON contract against the report crate's forensic test corpus.

mod common;
#[path = "../../sutram-fat/tests/common/mod.rs"]
mod fat_img;

use std::sync::Arc;

use jsonschema::Validator;
use serde_json::{json, Value};
use sutram_fs::FsParser;
use sutram_report::{generate, ReportOptions};

const SCHEMA_JSON: &str = include_str!("../../docs/schemas/report.v1.schema.json");
const STABLE_FIELDS_JSON: &str = include_str!("../../docs/schemas/report.v1.stable-fields.json");

fn schema() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("parse report schema")
}

fn assert_valid(validator: &Validator, label: &str, value: &Value) {
    if let Err(error) = validator.validate(value) {
        panic!(
            "{label}: report does not match v1 schema at {}: {error}",
            error.instance_path
        );
    }
}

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
    let validator = jsonschema::validator_for(&schema()).expect("compile report v1 schema");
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
    let validator = jsonschema::validator_for(&schema()).expect("compile report v1 schema");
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
