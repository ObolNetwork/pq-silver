use crate::progressive::active_fields;

#[test]
fn active_fields_clear_gaps() {
    assert_eq!(active_fields(4, &[2])[..2], [0b1011, 0]);
    assert_eq!(active_fields(10, &[])[..2], [0xff, 0b11]);
    assert_eq!(active_fields(13, &[1, 6, 7, 8, 9, 11])[..2], [0b0011_1101, 0b0001_0100]);
}
