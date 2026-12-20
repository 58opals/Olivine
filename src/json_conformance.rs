use crate::json::{Limits, Value, encode, parse};

#[test]
fn json_grammar_unicode_duplicates_and_fixed_limits() {
    let good = r#"{"a":[null,true,false,-0,1.25e+2],"\ud83d\ude00":"\u0000é"}"#;
    let value = parse(good.as_bytes(), Limits::WIRE).unwrap();
    assert_eq!(
        parse(&encode(&value, Limits::WIRE).unwrap(), Limits::WIRE).unwrap(),
        value
    );
    for bad in [
        r#"{"a":0,"\u0061":1}"#,
        r#""\ud800""#,
        "[1,]",
        "01",
        "1.",
        "+1",
        "1e",
        "true false",
        "\u{feff}null",
    ] {
        assert!(parse(bad.as_bytes(), Limits::WIRE).is_err(), "{bad}");
    }
    assert!(parse(&[b'"', 0xff, b'"'], Limits::WIRE).is_err());
    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    assert!(parse(deep.as_bytes(), Limits::SNAPSHOT).is_err());
    let large = Value::Array(vec![Value::Null; 1025]);
    assert!(encode(&large, Limits::WIRE).is_err());
    let bytes = encode(&large, Limits::SNAPSHOT).unwrap();
    assert!(parse(&bytes, Limits::WIRE).is_err());
    assert_eq!(parse(&bytes, Limits::SNAPSHOT).unwrap(), large);
}
