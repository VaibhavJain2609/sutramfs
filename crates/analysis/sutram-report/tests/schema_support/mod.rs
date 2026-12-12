use jsonschema::Validator;
use serde_json::{json, Value};

pub fn schema() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../docs/schemas/report.v1.schema.json"
    ))
    .expect("parse report v1 schema")
}

pub fn closed_validator(mut schema: Value) -> Validator {
    // Consumer validation allows additive fields, but production output must
    // document every field it emits. A record has `properties`; dictionary
    // schemas (like meta) do not, so their extra keys remain allowed.
    fn close_records(schema: &mut Value) {
        if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            for property in properties.values_mut() {
                close_records(property);
            }
            schema["additionalProperties"] = json!(false);
        }
        if let Some(items) = schema.get_mut("items") {
            close_records(items);
        }
    }
    close_records(&mut schema);
    jsonschema::validator_for(&schema).expect("compile closed report v1 schema")
}

pub fn assert_valid(validator: &Validator, label: &str, value: &Value) {
    if let Err(error) = validator.validate(value) {
        panic!(
            "{label}: report does not match v1 schema at {}: {error}",
            error.instance_path
        );
    }
}
